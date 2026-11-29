package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/go-sql-driver/mysql"
)

func TestSetupInspectionRemediatesOnlyVerifiedMissingGrants(t *testing.T) {
	for _, localHelp := range []bool{false, true} {
		db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		settings := candidate()
		settings.User = "nightly_backup"
		settings.Databases = []string{"private_game", "other%game", "complete"}
		mock.ExpectPing()
		mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("nightly_backup@172.19.0.1"))
		mock.ExpectQuery("SELECT VERSION").WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow("8.0.20-vendor-suffix"))
		expectPartialRevokes(mock, false)
		mock.ExpectQuery("SHOW DATABASES").WillReturnRows(sqlmock.NewRows([]string{"Database"}).AddRow("private_game").AddRow("other%game").AddRow("complete"))
		for _, name := range settings.Databases {
			mock.ExpectExec("USE " + quoteIdentifier(name)).WillReturnResult(sqlmock.NewResult(0, 0))
		}
		mock.ExpectQuery("SHOW GRANTS").WillReturnRows(sqlmock.NewRows([]string{"grants"}).
			AddRow("GRANT USAGE ON *.* TO `nightly_backup`@`localhost` IDENTIFIED BY PASSWORD 'authentication-hash'").
			AddRow("GRANT SELECT, SHOW VIEW, EVENT ON `private\\_game`.* TO `nightly_backup`@`localhost`").
			AddRow("GRANT SELECT, TRIGGER ON `other\\%game`.* TO `nightly_backup`@`localhost`").
			AddRow("GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `complete`.* TO `nightly_backup`@`localhost`"))
		if localHelp {
			mock.ExpectQuery("SELECT CURRENT_USER").WillReturnRows(sqlmock.NewRows([]string{"identity"}).AddRow("nightly_backup@localhost"))
		}
		r := inspectSession(context.Background(), db, settings, localHelp)
		if r.Passed() || r.Checks[4].Passed || !strings.Contains(r.Checks[4].Message, "TRIGGER") {
			t.Fatalf("required privileges were not checked: %+v", r.Checks)
		}
		for _, forbidden := range []string{"private_game", "other%game", "nightly_backup", "authentication-hash", "GRANT "} {
			if strings.Contains(fmt.Sprint(r.Checks), forbidden) {
				t.Fatalf("shared checks exposed %q", forbidden)
			}
		}
		if localHelp {
			want := []string{
				"GRANT TRIGGER ON `private\\_game`.* TO 'nightly_backup'@'localhost'",
				"GRANT SHOW VIEW, EVENT ON `other\\%game`.* TO 'nightly_backup'@'localhost'",
				"GRANT SHOW_ROUTINE ON *.* TO 'nightly_backup'@'localhost'",
			}
			if r.BackupRepair == nil || !slices.Equal(r.BackupRepair.Statements, want) {
				t.Fatalf("incorrect local help: %+v", r.BackupRepair)
			}
			serialized, err := json.Marshal(r)
			if err != nil || strings.Contains(string(serialized), "GRANT ") || strings.Contains(string(serialized), "nightly_backup") {
				t.Fatal("local repair SQL was serializable with the report")
			}
		} else if r.BackupRepair != nil {
			t.Fatal("shared inspection generated local repair SQL")
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMariaDBRepairDoesNotRequestRoutineAccessOutsideMissingSchemas(t *testing.T) {
	const account = "'backup'@'localhost'"
	grants := []string{
		"GRANT SELECT, SHOW VIEW, EVENT, TRIGGER, SHOW CREATE ROUTINE ON `ready`.* TO " + account,
		"GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `needs\\_routine`.* TO " + account,
	}
	scope := []string{"ready", "needs_routine"}
	needs := requiredBackupGrants(grants, scope, "mariadb", mariadbScopedRoutineGrant)
	want := []string{"GRANT SHOW CREATE ROUTINE ON `needs\\_routine`.* TO " + account}
	if got := needs.statements(account, mariadbScopedRoutineGrant); !slices.Equal(got, want) {
		t.Fatalf("wanted only the missing schema-level routine grant, got %q", got)
	}
}

func TestSetupInspectionDistinguishesVerifiedFromAmbiguousDatabaseDenial(t *testing.T) {
	for _, test := range []struct {
		name, wantHint, wantSelection string
		version, identity             string
		errCode                       uint16
		visible, partialRevokes       bool
	}{
		{"visible and denied", "", "Insufficient", "11.4.8-MariaDB", "backup@172.19.0.1", 1044, true, false},
		{"hidden or absent", "hidden or misspelled", "Insufficient", "11.4.8-MariaDB", "", 1044, false, false},
		{"reported absent", "", "does not exist", "11.4.8-MariaDB", "", 1049, false, false},
		{"unsafe matched host", "exact account host", "Insufficient", "11.4.8-MariaDB", "backup@%", 1044, true, false},
		{"proxy or anonymous account", "matching username", "Insufficient", "11.4.8-MariaDB", "not_backup@localhost", 1044, true, false},
		{"missing matched account", "matching username", "Insufficient", "11.4.8-MariaDB", "", 1044, true, false},
		{"untemplatable server", "unsupported version", "Insufficient", "8.0.19", "", 1044, true, false},
		{"unknown patch version", "unsupported version", "Insufficient", "8.4", "", 1044, true, false},
		{"partial revokes", "partial_revokes", "Insufficient", "8.4.0", "", 1044, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectPing()
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("backup@172.19.0.1"))
			mock.ExpectQuery("SELECT VERSION").WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow(test.version))
			if !strings.Contains(test.version, "MariaDB") {
				expectPartialRevokes(mock, test.partialRevokes)
			}
			databases := sqlmock.NewRows([]string{"Database"}).AddRow("information_schema")
			if test.visible {
				databases.AddRow("game")
			}
			mock.ExpectQuery("SHOW DATABASES").WillReturnRows(databases)
			mock.ExpectExec("USE `game`").WillReturnError(&mysql.MySQLError{Number: test.errCode, Message: "raw-error never-print-this"})
			if test.visible {
				mock.ExpectQuery("SHOW GRANTS").WillReturnRows(sqlmock.NewRows([]string{"grants"}).AddRow("GRANT USAGE ON *.* TO `backup`@`172.19.0.1` IDENTIFIED BY PASSWORD 'authentication-hash'"))
				if test.identity != "" {
					mock.ExpectQuery("SELECT CURRENT_USER").WillReturnRows(sqlmock.NewRows([]string{"identity"}).AddRow(test.identity))
				} else if test.name == "missing matched account" {
					mock.ExpectQuery("SELECT CURRENT_USER").WillReturnError(errors.New("raw-error never-print-this"))
				}
			}
			r := inspectSession(context.Background(), db, candidate(), true)
			if r.Passed() || !strings.Contains(r.Checks[3].Message, test.wantSelection) {
				t.Fatalf("database selection result wrong: %+v", r.Checks)
			}
			if test.errCode == 1049 {
				if r.BackupRepair != nil {
					t.Fatal("generated grant help for a database that does not exist")
				}
			} else if test.wantHint != "" {
				if r.BackupRepair == nil || len(r.BackupRepair.Statements) != 0 || !strings.Contains(r.BackupRepair.Guidance, test.wantHint) {
					t.Fatalf("expected non-SQL guidance, got %+v", r.BackupRepair)
				}
			} else {
				want := []string{"GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `game`.* TO 'backup'@'172.19.0.1'", "GRANT SHOW CREATE ROUTINE ON `game`.* TO 'backup'@'172.19.0.1'"}
				if r.BackupRepair == nil || !slices.Equal(r.BackupRepair.Statements, want) {
					t.Fatalf("verified no-access case should have actionable grants: %+v", r.BackupRepair)
				}
			}
			for _, forbidden := range []string{"never-print-this", "raw-error", "authentication-hash"} {
				if strings.Contains(fmt.Sprintf("%+v %+v", r.Checks, r.BackupRepair), forbidden) {
					t.Fatalf("leaked untrusted server content: %q", forbidden)
				}
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
