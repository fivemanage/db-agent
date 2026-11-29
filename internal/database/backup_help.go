package database

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

// BackupGrantHelp is for local interactive setup only, not diagnostic checks.
type BackupGrantHelp struct {
	Statements []string
	Guidance   string
}

func backupGrantHelp(ctx context.Context, db databaseInspector, r Report, user, routine string, needs backupGrantNeeds, denied []string) *BackupGrantHelp {
	if r.Administrative || r.CanCreateUser || strings.EqualFold(user, "root") {
		return nil
	}
	if len(needs.schemas) == 0 && len(needs.routineSchemas) == 0 || !denialsExplained(denied, needs.schemas) {
		return &BackupGrantHelp{Guidance: "Ask your database administrator to check why this login cannot use the selected database(s) over TCP. No grant SQL is shown because the direct grants do not explain the denial."}
	}
	for _, schema := range needs.schemas {
		if !grantTemplateSchema(schema.name) {
			return &BackupGrantHelp{Guidance: "Ask your database administrator to verify the exact database name(s) and add only the missing backup privileges. The scope cannot be safely templated."}
		}
	}
	if routine == "" {
		return &BackupGrantHelp{Guidance: "Ask your database administrator to confirm the engine and full server version on this port and which least-privilege grants it supports. No grant SQL is shown for an unverified or unsupported version."}
	}
	if routine == mariadbScopedRoutineGrant {
		for _, schema := range needs.routineSchemas {
			if !grantTemplateSchema(schema) {
				return &BackupGrantHelp{Guidance: "Ask your database administrator to check the exact schema for missing routine visibility; its name cannot be safely templated."}
			}
		}
	}
	var identity string
	if err := db.QueryRowContext(ctx, "SELECT CURRENT_USER()").Scan(&identity); err != nil {
		identity = ""
	}
	at := strings.LastIndexByte(identity, '@')
	if at <= 0 || identity[:at] != user || !safeGrantText(user) || strings.Contains(user, " TO ") || validateClientHost(identity[at+1:]) != nil {
		return &BackupGrantHelp{Guidance: "Ask your database administrator to check CURRENT_USER() from this login over the same local TCP connection. No grant SQL is shown without a verified matching username and exact account host; use a dedicated exact-host account, not a wildcard or subnet."}
	}
	account := "'" + strings.ReplaceAll(user, "'", "''") + "'@'" + identity[at+1:] + "'"
	return &BackupGrantHelp{Statements: needs.statements(account, routine)}
}

func denialsExplained(denied []string, needs []schemaGrantNeed) bool {
	for _, name := range denied {
		found := false
		for _, schema := range needs {
			found = found || schema.name == name
		}
		if !found {
			return false
		}
	}
	return true
}

func grantTemplateSchema(name string) bool {
	return name != "" && !systemDatabase(name) && safeGrantText(name) && !strings.ContainsAny(name, "./") && !strings.HasSuffix(name, " ")
}

func safeGrantText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\\') && !strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) })
}
