package database

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

type schemaGrantMode uint8

const (
	schemaGrantUnknown schemaGrantMode = iota
	schemaGrantPatterns
	schemaGrantLiteral
)

func readSchemaGrantMode(ctx context.Context, db accountExecutor, driver, version string) schemaGrantMode {
	if driver == "mariadb" {
		return schemaGrantPatterns
	}
	if driver != "mysql" {
		return schemaGrantUnknown
	}
	major, minor := versionNumbers(version)
	parts := strings.Split(version, ".")
	if major == 5 && minor == 7 {
		return schemaGrantPatterns
	}
	if major == 8 && minor == 0 && len(parts) == 3 {
		if patch, err := strconv.Atoi(parts[2]); err == nil && patch < 16 {
			return schemaGrantPatterns
		}
	}
	if major < 8 {
		return schemaGrantUnknown
	}
	var partialRevokes bool
	if err := db.QueryRowContext(ctx, "SELECT @@global.partial_revokes").Scan(&partialRevokes); err != nil {
		return schemaGrantUnknown
	}
	if partialRevokes {
		return schemaGrantLiteral
	}
	return schemaGrantPatterns
}

func splitDirectGrant(grant string) (privileges, scope string, ok bool) {
	if !strings.HasPrefix(grant, "GRANT ") || strings.HasPrefix(grant, "GRANT `") {
		return "", "", false
	}
	start := strings.Index(grant, " ON ")
	end := strings.LastIndex(grant, " TO ")
	if start < 6 || end <= start+4 {
		return "", "", false
	}
	// Role and PUBLIC grants are not direct grants to a user@host account.
	_, rest, userOK := grantIdentifier(grant[end+4:])
	if !userOK || !strings.HasPrefix(rest, "@") {
		return "", "", false
	}
	host, rest, hostOK := grantIdentifier(rest[1:])
	return grant[6:start], grant[start+4 : end], hostOK && host != "" && (rest == "" || strings.HasPrefix(rest, " "))
}

func mariaDBRoleMembership(grant string) bool {
	body, ok := strings.CutPrefix(grant, "GRANT ")
	if !ok || !strings.HasPrefix(body, "`") {
		return false
	}
	role, rest, ok := grantIdentifier(body)
	if !ok || role == "" {
		return false
	}
	recipient, ok := strings.CutPrefix(rest, " TO ")
	if !ok {
		return false
	}
	user, rest, ok := grantIdentifier(recipient)
	if !ok || user == "" || !strings.HasPrefix(rest, "@") {
		return false
	}
	host, rest, ok := grantIdentifier(rest[1:])
	return ok && host != "" && rest == ""
}

func usesWildcardGrant(grants, databases []string, mode schemaGrantMode) bool {
	for _, grant := range grants {
		_, scope, _ := splitDirectGrant(grant)
		for _, name := range databases {
			if matches, wildcard, _ := matchSchemaGrant(scope, name, mode); matches && wildcard {
				return true
			}
		}
	}
	return false
}

// Only the common SHOW GRANTS identifier forms are needed here. Unrecognized
// rendering is not evidence that a privilege is either present or missing.
func grantIdentifier(value string) (identifier, rest string, ok bool) {
	if value == "" {
		return "", "", false
	}
	quote := value[0]
	if quote != '`' && quote != '\'' && quote != '"' {
		i := 0
		for i < len(value) && (asciiGrantChar(value[i]) || value[i] == '_') {
			i++
		}
		return value[:i], value[i:], i > 0
	}
	var decoded strings.Builder
	for i := 1; i < len(value); i++ {
		if value[i] == quote {
			if i+1 == len(value) || value[i+1] != quote {
				return decoded.String(), value[i+1:], true
			}
			i++
		}
		decoded.WriteByte(value[i])
	}
	return "", "", false
}

func asciiGrantChar(ch byte) bool {
	return ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
}

func tableGrantScope(scope string) (schema, table string, ok bool) {
	schema, rest, ok := grantIdentifier(scope)
	if !ok || !strings.HasPrefix(rest, ".") {
		return "", "", false
	}
	table, rest, ok = grantIdentifier(rest[1:])
	return schema, table, ok && rest == "" && schema != "" && table != ""
}

func unrelatedMariaDBPublicGrant(grant string, databases []string) bool {
	grant, ok := strings.CutPrefix(grant, "GRANT ")
	if !ok {
		return false
	}
	grant, ok = strings.CutSuffix(grant, " TO PUBLIC")
	if !ok {
		return false
	}
	privileges, scope, ok := strings.Cut(grant, " ON ")
	if !ok || privileges == "" || strings.Contains(privileges, " TO ") {
		return false
	}

	// MariaDB 11.8+ installers ship default PUBLIC grants on `test` and `test\_%`.
	if mariaDBDefaultTestScope(scope) {
		for _, name := range databases {
			matches, _, known := matchSchemaGrant(scope, name, schemaGrantPatterns)
			if matches || !known {
				return false
			}
		}
		return true
	}

	for _, privilege := range strings.Split(privileges, ",") {
		switch strings.TrimSpace(privilege) {
		case "SELECT", "SHOW VIEW":
		default:
			return false
		}
	}

	if strings.HasSuffix(scope, ".*") && scope != "*.*" {
		for _, name := range databases {
			matches, wildcard, known := matchSchemaGrant(scope, name, schemaGrantPatterns)
			if matches || wildcard || !known {
				return false
			}
		}
		return true
	}
	schema, _, ok := tableGrantScope(scope)
	if !ok {
		return false
	}
	for _, name := range databases {
		if strings.EqualFold(schema, name) {
			return false
		}
	}
	return true
}

func mariaDBDefaultTestScope(scope string) bool {
	if !strings.HasSuffix(scope, ".*") {
		return false
	}
	name, rest, ok := grantIdentifier(scope)
	return ok && rest == ".*" && (name == "test" || name == `test\_%`)
}

func exactSelectedScope(scope string, databases []string, mode schemaGrantMode) bool {
	for _, name := range databases {
		if matches, wildcard, known := matchSchemaGrant(scope, name, mode); known && matches && !wildcard {
			return true
		}
	}
	return false
}

// Backup checks need one database-wide grant, not a union of grants on
// individual tables. MySQL and MariaDB can use the first matching db ACL
// rather than combining overlapping patterns; never infer through an overlap.
func grantVerificationProblem(grants, databases []string, mode schemaGrantMode) string {
	if len(grants) == 0 {
		return "The server returned no grant information. Ask your DBA to verify a dedicated backup login with direct grants."
	}
	for _, grant := range grants {
		if strings.HasPrefix(grant, "REVOKE ") {
			return "Account has partial revokes. Ask your DBA to verify a dedicated backup login with direct grants and no partial revokes; positive grants alone do not prove access."
		}
		if _, _, ok := splitDirectGrant(grant); !ok {
			return "Role-based or unrecognized grants cannot be verified. Use a dedicated backup login with direct grants."
		}
	}
	if mode == schemaGrantUnknown {
		return "Could not verify schema-grant rules (MySQL partial_revokes). Ask your DBA to verify the exact grants; do not change the setting for setup."
	}
	for _, name := range databases {
		matchingScopes := map[string]bool{}
		var patternMatches bool
		for _, grant := range grants {
			_, scope, _ := splitDirectGrant(grant)
			if name == "mysql" {
				// Legacy routine visibility uses an exact grant on mysql.proc.
				if db, table, ok := tableGrantScope(scope); ok && strings.EqualFold(db, name) && strings.EqualFold(table, "proc") && (db != name || table != "proc") {
					return "The routine grant scope cannot be verified. Ask your DBA to check the exact grants for routine visibility."
				}
			}
			matches, pattern, known := matchSchemaGrant(scope, name, mode)
			if !known {
				return "A database grant scope cannot be verified. Ask your DBA to check the exact schema and the account's direct grants."
			}
			if matches {
				matchingScopes[scope] = true
				patternMatches = patternMatches || pattern
			}
		}
		if patternMatches && len(matchingScopes) > 1 {
			return "Overlapping database grant patterns cannot be verified. Ask your DBA to prepare a dedicated backup login with exact schema grants."
		}
	}
	return ""
}

func matchSchemaGrant(scope, schema string, mode schemaGrantMode) (matches, wildcard, known bool) {
	if scope == "*.*" || !strings.HasSuffix(scope, ".*") {
		return false, false, true
	}
	name, rest, ok := grantIdentifier(scope)
	if !ok || rest != ".*" || mode == schemaGrantUnknown {
		return false, false, false
	}
	if mode == schemaGrantLiteral {
		return name == schema, false, !strings.ContainsRune(name, '\\') && (name == schema || !strings.EqualFold(name, schema))
	}

	var literal, pattern strings.Builder
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			i++
			if i == len(name) || !strings.ContainsRune(`\_%`, rune(name[i])) {
				return false, false, false
			}
		case '%':
			pattern.WriteString(".*")
			wildcard = true
			continue
		case '_':
			pattern.WriteByte('.')
			wildcard = true
			continue
		}
		literal.WriteByte(name[i])
		pattern.WriteString(regexp.QuoteMeta(name[i : i+1]))
	}
	if !wildcard {
		name := literal.String()
		return name == schema, false, name == schema || !strings.EqualFold(name, schema)
	}
	if strings.ContainsFunc(name+schema, func(r rune) bool { return r < ' ' || r > '~' }) {
		return false, true, false
	}
	exp, err := regexp.Compile("^" + pattern.String() + "$")
	if err != nil {
		return false, true, false
	}
	matches = exp.MatchString(schema)
	// A case-folded-only match can depend on the server's name normalization.
	if !matches {
		folded, _ := regexp.Compile("(?i)^" + pattern.String() + "$")
		if folded == nil || folded.MatchString(schema) {
			return false, true, false
		}
	}
	return matches, true, true
}
