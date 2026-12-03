package database

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/fivemanage/db-agent/internal/config"
	"github.com/go-sql-driver/mysql"
)

func TestBackupSetupIndependentlyChecksPrivilegeScopeAndEligibility(t *testing.T) {
	const (
		account  = " TO `backup`@`localhost`"
		complete = "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `e2e\\_game\\%data`.*" + account
		routine  = "GRANT SHOW_ROUTINE ON *.*" + account
	)
	for _, test := range []struct {
		name, want     string
		grants         []string
		partialRevokes bool
		wantPass       bool
	}{
		{"exact escaped schema", "", []string{complete, routine}, false, true},
		{"literal schema with partial_revokes on", "", []string{"GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `e2e_game%data`.*" + account, routine}, true, true},
		{"unrelated read wildcard", "", []string{complete, routine, "GRANT SELECT ON `other%`.*" + account}, false, true},
		{"scoped ALL with missing routine", "dedicated backup login", []string{"GRANT ALL PRIVILEGES ON `e2e\\_game\\%data`.*" + account}, false, false},
		{"otherwise complete with scoped writes", "dedicated backup login", []string{complete, routine, "GRANT INSERT ON `e2e_game%data`.`players`" + account}, false, false},
		{"matching wildcard read grant", "wildcard grant applies", []string{"GRANT SELECT, SHOW VIEW ON `e2e%`.*" + account, routine}, false, false},
		{"matching wildcard write grant", "dedicated backup login", []string{"GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `e2e%`.*" + account, routine}, false, false},
		{"overlap exact and wildcard", "Overlapping database grant patterns", []string{complete, routine, "GRANT SELECT ON `e2e%`.*" + account}, false, false},
		{"ambiguous wildcard case", "scope cannot be verified", []string{complete, routine, "GRANT SELECT ON `E2E%`.*" + account}, false, false},
		{"global SELECT restricted though USE works", "partial revokes", []string{
			"GRANT SELECT ON *.*" + account,
			"GRANT SHOW VIEW, EVENT, TRIGGER ON `e2e_game%data`.*" + account,
			"REVOKE SELECT ON `e2e_game%data` FROM `backup`@`localhost`",
		}, true, false},
		{"unexpanded roles", "Role-based", []string{complete, routine, "GRANT `extra_role`@`%`" + account}, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			settings := candidate()
			settings.Databases = []string{"e2e_game%data"}
			mock.ExpectPing()
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("backup@localhost"))
			mock.ExpectQuery("SELECT VERSION").WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow("8.4.11"))
			expectPartialRevokes(mock, test.partialRevokes)
			mock.ExpectQuery("SHOW DATABASES").WillReturnRows(sqlmock.NewRows([]string{"Database"}).AddRow(settings.Databases[0]))
			mock.ExpectExec("USE `e2e_game%data`").WillReturnResult(sqlmock.NewResult(0, 0))
			rows := sqlmock.NewRows([]string{"Grants"})
			for _, grant := range test.grants {
				rows.AddRow(grant)
			}
			mock.ExpectQuery("^SHOW GRANTS$").WillReturnRows(rows)
			r := inspectSession(context.Background(), db, settings, true)
			if r.Passed() != test.wantPass || !r.Checks[3].Passed {
				t.Fatalf("incorrect inspection: %+v", r.Checks)
			}
			message := r.Checks[4].Message
			if r.BackupRepair != nil {
				if len(r.BackupRepair.Statements) != 0 {
					t.Fatal("offered SQL for a write-capable or unverifiable backup login")
				}
				message += r.BackupRepair.Guidance
			}
			if !strings.Contains(message, test.want) {
				t.Fatalf("missing guidance %q: %s", test.want, message)
			}
			if test.name == "matching wildcard read grant" && strings.Contains(r.Checks[4].Message, "SELECT") {
				t.Fatal("an applicable wildcard grant was misreported as missing SELECT")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMariaDBBackupChecksWithPublicGrants(t *testing.T) {
	const direct = " ON `game`.* TO `backup`@`localhost`"
	const complete = "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE" + direct
	const missingSelect = "GRANT SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE" + direct
	const publicRead = "GRANT SELECT ON `unrelated`.`notes` TO PUBLIC"
	const defaultTestDB = "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, EVENT, TRIGGER, DELETE HISTORY, SHOW CREATE ROUTINE ON `test`.* TO PUBLIC"
	const defaultTestPrefix = "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, EVENT, TRIGGER, DELETE HISTORY, SHOW CREATE ROUTINE ON `test\\_%`.* TO PUBLIC"
	for _, test := range []struct {
		name, directGrant, publicGrant, database, wantFailure string
		setup, wantRepair                                     bool
	}{
		{name: "unrelated read on table", directGrant: complete, publicGrant: publicRead},
		{name: "unrelated read on schema", directGrant: complete, publicGrant: "GRANT SELECT, SHOW VIEW ON `unrelated`.* TO PUBLIC"},
		{name: "default MariaDB test schema grant", directGrant: complete, publicGrant: defaultTestDB},
		{name: "default MariaDB test prefix grant", directGrant: complete, publicGrant: defaultTestPrefix},
		{name: "setup accepts default MariaDB test schema grant", directGrant: complete, publicGrant: defaultTestDB, setup: true},
		{name: "setup accepts default MariaDB test prefix grant", directGrant: complete, publicGrant: defaultTestPrefix, setup: true},
		{name: "setup identifies missing direct SELECT with default test grant", directGrant: missingSelect, publicGrant: defaultTestPrefix, setup: true, wantRepair: true, wantFailure: "Missing direct backup privileges: SELECT"},
		{name: "default test grant still blocks when backing up test", directGrant: "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE ON `test`.* TO `backup`@`localhost`", publicGrant: defaultTestDB, database: "test", wantFailure: "Role-based or unrecognized grants"},
		{name: "default test prefix grant still blocks when backing up test_game", directGrant: "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE ON `test\\_game`.* TO `backup`@`localhost`", publicGrant: defaultTestPrefix, database: "test_game", wantFailure: "Role-based or unrecognized grants"},
		{name: "delegable default test grant still blocks", directGrant: complete, publicGrant: defaultTestDB + " WITH GRANT OPTION", wantFailure: "Role-based or unrecognized grants"},
		{name: "still requires direct SELECT", directGrant: missingSelect, publicGrant: publicRead, wantFailure: "Missing direct backup privileges: SELECT"},
		{name: "setup accepts unrelated read", directGrant: complete, publicGrant: publicRead, setup: true},
		{name: "setup identifies missing direct SELECT", directGrant: missingSelect, publicGrant: publicRead, setup: true, wantRepair: true, wantFailure: "Missing direct backup privileges: SELECT"},
		{name: "setup rejects inherited writes", directGrant: complete, publicGrant: "GRANT INSERT ON `unrelated`.`notes` TO PUBLIC", setup: true, wantFailure: "Role-based or unrecognized grants"},
		{name: "setup rejects inherited admin access", directGrant: complete, publicGrant: "GRANT CREATE USER ON *.* TO PUBLIC", setup: true, wantFailure: "Role-based or unrecognized grants"},
		{name: "write grant", directGrant: complete, publicGrant: "GRANT SELECT, INSERT ON `unrelated`.`notes` TO PUBLIC", wantFailure: "Role-based or unrecognized grants"},
		{name: "delegable grant", directGrant: complete, publicGrant: publicRead + " WITH GRANT OPTION", wantFailure: "Role-based or unrecognized grants"},
		{name: "selected schema", directGrant: complete, publicGrant: "GRANT SELECT ON `game`.`notes` TO PUBLIC", wantFailure: "Role-based or unrecognized grants"},
		{name: "routine metadata schema", directGrant: complete, publicGrant: "GRANT SELECT ON `mysql`.`proc` TO PUBLIC", wantFailure: "Role-based or unrecognized grants"},
		{name: "global read", directGrant: complete, publicGrant: "GRANT SELECT ON *.* TO PUBLIC", wantFailure: "Role-based or unrecognized grants"},
		{name: "wildcard scope", directGrant: complete, publicGrant: "GRANT SELECT ON `unrelated%`.* TO PUBLIC", wantFailure: "Role-based or unrecognized grants"},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			settings := candidate()
			schema := "game"
			if test.database != "" {
				schema = test.database
				settings.Databases = []string{schema}
			}
			mock.ExpectPing()
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("backup@localhost"))
			mock.ExpectQuery("SELECT VERSION").WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow("13.1.2-MariaDB"))
			mock.ExpectQuery("SHOW DATABASES").WillReturnRows(sqlmock.NewRows([]string{"Database"}).AddRow(schema))
			mock.ExpectExec("USE " + quoteIdentifier(schema)).WillReturnResult(sqlmock.NewResult(0, 0))
			mock.ExpectQuery("^SHOW GRANTS$").WillReturnRows(sqlmock.NewRows([]string{"Grants"}).AddRow(test.directGrant).AddRow(test.publicGrant))
			if test.wantRepair {
				mock.ExpectQuery("SELECT CURRENT_USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("backup@localhost"))
			}

			r := inspectSession(context.Background(), db, settings, test.setup)
			if r.Passed() != (test.wantFailure == "") || !strings.Contains(r.Checks[4].Message, test.wantFailure) {
				t.Fatalf("unexpected grant check: %+v", r.Checks)
			}
			if test.wantRepair {
				const grant = "GRANT SELECT ON `game`.* TO 'backup'@'localhost'"
				if r.BackupRepair == nil || len(r.BackupRepair.Statements) != 1 || r.BackupRepair.Statements[0] != grant {
					t.Fatalf("expected repair SQL for the missing direct grant, got %+v", r.BackupRepair)
				}
			} else if r.BackupRepair != nil && len(r.BackupRepair.Statements) != 0 {
				t.Fatal("offered unexpected repair SQL")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMariaDBBackupChecksWithAssignedRoles(t *testing.T) {
	const account = "`backup`@`localhost`"
	const complete = "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE ON `game`.* TO " + account
	const missingSelect = "GRANT SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE ON `game`.* TO " + account
	const assigned = "GRANT `reader` TO " + account
	const unverified = "Role-based or unrecognized grants"

	for _, tc := range []struct {
		name, directGrant, roleGrant, wantFailure string
		queryRole, roleQueryFails, setup          bool
		currentRole                               any
	}{
		{name: "inactive role does not block existing backup", directGrant: complete, roleGrant: assigned, queryRole: true},
		{name: "inactive role cannot supply missing direct SELECT", directGrant: missingSelect, roleGrant: assigned, queryRole: true, wantFailure: "Missing direct backup privileges: SELECT"},
		{name: "active role still blocks", directGrant: complete, roleGrant: assigned, queryRole: true, currentRole: "reader", wantFailure: unverified},
		{name: "unverified role state still blocks", directGrant: complete, roleGrant: assigned, queryRole: true, roleQueryFails: true, wantFailure: unverified},
		{name: "setup still rejects role membership", directGrant: complete, roleGrant: assigned, setup: true, wantFailure: unverified},
		{name: "setup rejects role names that look like SQL", directGrant: complete, roleGrant: "GRANT `reader ON game` TO " + account, setup: true, wantFailure: unverified},
		{name: "delegable role still blocks", directGrant: complete, roleGrant: assigned + " WITH ADMIN OPTION", wantFailure: unverified},
		{name: "a grant to a role is not membership", directGrant: complete, roleGrant: "GRANT SELECT ON `game`.* TO `reader`", wantFailure: unverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectPing()
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("backup@localhost"))
			mock.ExpectQuery("SELECT VERSION").WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow("11.4.13-MariaDB"))
			mock.ExpectQuery("SHOW DATABASES").WillReturnRows(sqlmock.NewRows([]string{"Database"}).AddRow("game"))
			mock.ExpectExec("USE `game`").WillReturnResult(sqlmock.NewResult(0, 0))
			mock.ExpectQuery("^SHOW GRANTS$").WillReturnRows(sqlmock.NewRows([]string{"Grants"}).AddRow(tc.directGrant).AddRow(tc.roleGrant))
			if tc.queryRole {
				role := mock.ExpectQuery(`^SELECT CURRENT_ROLE\(\)$`)
				if tc.roleQueryFails {
					role.WillReturnError(errors.New("private server error"))
				} else {
					role.WillReturnRows(sqlmock.NewRows([]string{"CURRENT_ROLE()"}).AddRow(tc.currentRole))
				}
			}

			r := inspectSession(context.Background(), db, candidate(), tc.setup)
			if r.Passed() != (tc.wantFailure == "") || !strings.Contains(r.Checks[4].Message, tc.wantFailure) {
				t.Fatalf("unexpected grant check: %+v", r.Checks)
			}
			if r.BackupRepair != nil && len(r.BackupRepair.Statements) != 0 {
				t.Fatal("offered repair SQL despite role membership")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeniedDatabaseDiscoveryUsesExplicitScopeWhenPossible(t *testing.T) {
	for _, test := range []struct {
		name      string
		discovery uint16
		use       uint16
		verify    bool
	}{
		{"skip-show-database but selectable", 1227, 0, true},
		{"skip-show-database and no access", 1227, 1044, false},
		{"unexpected discovery error", 9999, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectPing()
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("backup@localhost"))
			mock.ExpectQuery("SELECT VERSION").WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow("11.4.13-MariaDB"))
			mock.ExpectQuery("SHOW DATABASES").WillReturnError(&mysql.MySQLError{Number: test.discovery, Message: "raw database error"})
			if test.discovery != 9999 {
				use := mock.ExpectExec("USE `game`")
				if test.use == 0 {
					use.WillReturnResult(sqlmock.NewResult(0, 0))
					mock.ExpectQuery("^SHOW GRANTS$").WillReturnRows(sqlmock.NewRows([]string{"Grants"}).AddRow("GRANT SELECT, SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE ON `game`.* TO `backup`@`localhost`"))
				} else {
					use.WillReturnError(&mysql.MySQLError{Number: test.use, Message: "raw database error"})
				}
			}
			r := inspectSession(context.Background(), db, candidate(), true)
			if r.Passed() != test.verify || !test.verify && (!r.Checks[4].Skipped || strings.Contains(r.Checks[3].Message, "raw database error")) {
				t.Fatalf("incorrect scope inspection: %+v", r.Checks)
			}
			if test.use != 0 && (r.BackupRepair == nil || len(r.BackupRepair.Statements) != 0 || !strings.Contains(r.BackupRepair.Guidance, "hidden or misspelled")) {
				t.Fatal("SHOW DATABASES denial yielded grant SQL or no safe guidance")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestProvisionBackupAccountRejectsUnsafeGrantModeBeforeDDL(t *testing.T) {
	for _, knownOn := range []bool{false, true} {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		settings := candidate()
		settings.Databases = []string{"e2e_game%data"}
		statements, err := LocalBackupAccountSQL("mysql", "8.4.11", settings.Databases, settings.Host, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("root@localhost"))
		if knownOn {
			expectPartialRevokes(mock, true)
		} else {
			mock.ExpectQuery("SELECT @@global.partial_revokes").WillReturnError(errors.New("raw-private-error"))
		}
		err = provisionAccount(context.Background(), db, settings, "mysql", "8.4.11", "localhost", statements, func(config.DatabaseConfig) error {
			t.Fatal("unsafe grant mode reached persistence")
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "no account was created") || strings.Contains(err.Error(), "raw-private-error") {
			t.Fatalf("unsafe grant mode not stopped before DDL: %v", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	}
}
