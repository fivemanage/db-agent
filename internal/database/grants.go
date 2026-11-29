package database

import (
	"context"
	"database/sql"
	"strings"
)

func readGrants(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]string, error) {
	return queryGrants(ctx, db, "SHOW GRANTS FOR CURRENT_USER")
}

func queryGrants(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string) ([]string, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []string
	for rows.Next() {
		var grant string
		if err := rows.Scan(&grant); err != nil {
			return nil, err
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

type schemaGrantNeed struct {
	name       string
	privileges []string
}

type backupGrantNeeds struct {
	schemas        []schemaGrantNeed
	routineSchemas []string
}

// The diagnostic contract is a logical, nonlocking dump with --no-tablespaces.
// Physical backup grants and filesystem access require separate validation.
func requiredBackupGrants(grants, databases []string, driver, routine string) backupGrantNeeds {
	return requiredBackupGrantsInMode(grants, databases, driver, routine, schemaGrantPatterns)
}

func requiredBackupGrantsInMode(grants, databases []string, driver, routine string, mode schemaGrantMode) backupGrantNeeds {
	var needs backupGrantNeeds
	has := func(privilege, schema, table string) bool {
		return hasGrantInMode(grants, privilege, schema, table, mode)
	}
	allRoutines := has("SELECT", "", "")
	if driver == "mariadb" || routine == legacyRoutineGrant {
		allRoutines = allRoutines || has("SELECT", "mysql", "proc")
	}
	if driver == "mysql" {
		allRoutines = allRoutines || has("SHOW_ROUTINE", "", "")
	} else if driver == "mariadb" {
		allRoutines = allRoutines || has(mariadbScopedRoutineGrant, "", "")
	}
	seen := make(map[string]bool)
	for _, name := range databases {
		if seen[name] {
			continue
		}
		seen[name] = true
		schema := schemaGrantNeed{name: name}
		for _, privilege := range []string{"SELECT", "SHOW VIEW", "EVENT", "TRIGGER"} {
			if !has(privilege, name, "") {
				schema.privileges = append(schema.privileges, privilege)
			}
		}
		if len(schema.privileges) > 0 {
			needs.schemas = append(needs.schemas, schema)
		}
		if !allRoutines && !(routine == mariadbScopedRoutineGrant && has(mariadbScopedRoutineGrant, name, "")) {
			needs.routineSchemas = append(needs.routineSchemas, name)
		}
	}
	return needs
}

func (needs backupGrantNeeds) messages(driver string) []string {
	var missing []string
	for _, schema := range needs.schemas {
		for _, privilege := range schema.privileges {
			missing = appendUnique(missing, privilege+" on the selected database(s)")
		}
	}
	if len(needs.routineSchemas) > 0 {
		if driver == "mysql" {
			missing = append(missing, "routine visibility (SHOW_ROUTINE on MySQL 8.0.20+, or SELECT on mysql.proc on MySQL 5.7)")
		} else {
			missing = append(missing, "routine visibility (schema-level SHOW CREATE ROUTINE on MariaDB 11.3+, or SELECT on mysql.proc on earlier MariaDB versions)")
		}
	}
	return missing
}

func (needs backupGrantNeeds) statements(account, routine string) []string {
	var statements []string
	for _, schema := range needs.schemas {
		statements = append(statements, "GRANT "+strings.Join(schema.privileges, ", ")+" ON "+quoteGrantIdentifier(schema.name)+".* TO "+account)
	}
	if len(needs.routineSchemas) > 0 {
		if routine == mariadbScopedRoutineGrant {
			for _, name := range needs.routineSchemas {
				statements = append(statements, "GRANT "+routine+" ON "+quoteGrantIdentifier(name)+".* TO "+account)
			}
		} else {
			statements = append(statements, "GRANT "+routine+" TO "+account)
		}
	}
	return statements
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func administrativeGrants(grants, databases []string, mode schemaGrantMode) bool {
	for _, grant := range grants {
		privileges, scope, direct := splitDirectGrant(grant)
		if !direct || strings.Contains(grant, " WITH GRANT OPTION") {
			return true
		}
		for _, privilege := range strings.Split(privileges, ",") {
			switch strings.TrimSpace(privilege) {
			case "USAGE", "SELECT", "SHOW VIEW", "SHOW DATABASES", "SHOW_ROUTINE", "SHOW CREATE ROUTINE":
			case "TRIGGER", "EVENT":
				// These dump privileges also permit object changes. Only allow
				// them on a literal, selected schema, never on a pattern.
				if !exactSelectedScope(scope, databases, mode) {
					return true
				}
			default:
				return true
			}
		}
	}
	return false
}

func hasGrant(grants []string, privilege, schema, table string) bool {
	return hasGrantInMode(grants, privilege, schema, table, schemaGrantPatterns)
}

func hasGrantInMode(grants []string, privilege, schema, table string, mode schemaGrantMode) bool {
	for _, grant := range grants {
		privileges, scope, direct := splitDirectGrant(grant)
		if !direct || !grantScopeCovers(scope, schema, table, mode) {
			continue
		}
		for _, p := range strings.Split(privileges, ",") {
			p = strings.TrimSpace(p)
			if p == privilege || p == "ALL PRIVILEGES" {
				return true
			}
		}
	}
	return false
}

func grantScopeCovers(scope, schema, table string, mode schemaGrantMode) bool {
	if scope == "*.*" {
		return true
	}
	if schema == "" {
		return false
	}
	matches, _, known := matchSchemaGrant(scope, schema, mode)
	if known && matches {
		return true
	}
	if table == "" {
		return false
	}
	db, object, ok := tableGrantScope(scope)
	return ok && db == schema && object == table
}
