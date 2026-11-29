package cmd

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/fivemanage/db-agent/internal/database"
)

func TestBackupAccountHelpReturnsDirectlyToLogin(t *testing.T) {
	var output bytes.Buffer
	input := bufio.NewReader(strings.NewReader("?\n2\n\n\ndb_agent_backup\ne2e_game%data\n"))
	candidate, err := promptDatabaseConnection(input, &output, config.DatabaseConfig{}, func() (string, error) {
		if !strings.Contains(output.String(), "Which database login should I use?") {
			t.Fatal("asked for a secret before showing help")
		}
		return "backup-private-password", nil
	})
	if err != nil || candidate.User != "db_agent_backup" || candidate.Password != "backup-private-password" || len(candidate.Databases) != 1 || candidate.Databases[0] != "e2e_game%data" {
		t.Fatalf("help did not return to normal login setup: %v", err)
	}
	text := output.String()
	for _, want := range []string{
		"Have a backup login?", "Have an admin login?", "won't save the admin password", "Ask whoever manages your database",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("help did not show %q", want)
		}
	}
	for _, forbidden := range []string{"backup-private-password", "Confirmed engine", "Server version", "client host", "SELECT VERSION", "CREATE USER", "GRANT "} {
		if strings.Contains(text, forbidden) {
			t.Errorf("help included %q", forbidden)
		}
	}
}

func assertNoBareGrantLines(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "GRANT ") {
			t.Fatalf("display exposed a separately runnable legacy grant: %q", line)
		}
	}
}

func TestManualGrantRendererRejectsMalformedVersions(t *testing.T) {
	for _, test := range []struct{ driver, version string }{{"mysql", "8."}, {"mariadb", "11."}} {
		var output bytes.Buffer
		printManualAccountGrants(&output, test.driver, test.version, []string{"GRANT SELECT ON `game`.* TO 'backup'@'localhost'"})
		if text := output.String(); !strings.Contains(text, "No grant SQL is shown") || strings.Contains(text, "GRANT SELECT") || strings.Contains(text, "SET SESSION") {
			t.Fatalf("%s %q yielded grant or session SQL: %s", test.driver, test.version, text)
		}
	}
}

func TestLegacyBackupRepairDoesNotExposeBareReplayableGrants(t *testing.T) {
	for _, test := range []struct{ driver, version, prefix string }{
		{"mariadb", "10.11.19", "FOR "},
		{"mysql", "5.7.44", "-- "},
	} {
		t.Run(test.driver, func(t *testing.T) {
			const grant = "GRANT TRIGGER ON `exact\\_game`.* TO 'backup'@'localhost'"
			var output bytes.Buffer
			_, _, err := inspectBackupLogin(context.Background(), bufio.NewReader(strings.NewReader("3\n")), &output, config.DatabaseConfig{}, func(context.Context, config.DatabaseConfig) database.Report {
				r := setupReport(false)
				r.Driver, r.Version = test.driver, test.version
				r.BackupRepair = &database.BackupGrantHelp{Statements: []string{grant}}
				return r
			})
			text := output.String()
			if err != errCancelDatabaseSetup || !strings.Contains(text, test.prefix+grant+";") {
				t.Fatalf("missing exact, guarded grant guidance: %v, %s", err, text)
			}
			assertNoBareGrantLines(t, text)
			want := "SET STATEMENT sql_mode = " + grantModeWithNoAutoCreateUser + "\n      FOR " + grant + ";"
			if test.driver == "mysql" {
				want = "SELECT FIND_IN_SET('NO_AUTO_CREATE_USER', @@SESSION.sql_mode) > 0 AS no_auto_create_user;"
				if !strings.Contains(text, "Stop on any error or if the check does not return 1") {
					t.Fatal("reference lacked a fail-closed same-session check")
				}
			}
			if !strings.Contains(text, want) || strings.Contains(text, "CREATE USER") || strings.Contains(text, "SET GLOBAL") {
				t.Fatalf("repair was not guarded or offered DDL outside grant repair: %s", text)
			}
		})
	}
}

func TestBackupRepairRecheckKeepsLoginInMemoryAndNeverProvisions(t *testing.T) {
	for _, scenario := range []struct {
		name, actions        string
		reads, inspections   int
		save, guidance       bool
		additionalPrivileges string
	}{
		{"fixed", "1\ny\n", 1, 2, true, false, ""},
		{"fixed after non-SQL guidance", "1\ny\n", 1, 2, true, true, ""},
		{"two rechecks", "1\n1\ny\n", 1, 3, true, false, ""},
		{"change login", "2\n1\ny\n", 2, 2, true, false, ""},
		{"cancel", "3\n", 1, 1, false, false, ""},
		{"recheck cannot trigger admin provisioning", "1\nn\n", 1, 2, false, false, "admin"},
		{"otherwise complete recheck cannot save scoped writes", "1\nn\n", 1, 2, false, false, "scoped write"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const sql = "GRANT TRIGGER ON `game`.* TO 'backup'@'localhost'"
			var output bytes.Buffer
			var reads, inspections, saves int
			setup := databaseSetup{
				inspect: func(_ context.Context, c config.DatabaseConfig) database.Report {
					inspections++
					wantUser := "backup"
					if reads > 1 {
						wantUser = "replacement"
					}
					if c.User != wantUser || c.Password != "private-password" || len(c.Databases) != 1 || c.Databases[0] != "game" {
						t.Fatal("inspection lost the selected scope or credentials")
					}
					r := setupReport(scenario.additionalPrivileges == "admin" && inspections == 2)
					if scenario.additionalPrivileges == "scoped write" && inspections == 2 {
						r.Administrative = true
					}
					if inspections == 1 || scenario.name == "two rechecks" && inspections == 2 {
						r.Checks[4] = database.Check{Name: "Required grants", Message: "Missing TRIGGER"}
						r.BackupRepair = &database.BackupGrantHelp{Statements: []string{sql}}
						if scenario.guidance {
							r.BackupRepair = &database.BackupGrantHelp{Guidance: "Ask your administrator to verify the database name."}
						}
					}
					return r
				},
				provision: func(context.Context, config.DatabaseConfig, string, string, string, func(config.DatabaseConfig) error) error {
					t.Fatal("permission retry tried to provision an account")
					return nil
				},
				save: func(c config.DatabaseConfig) error {
					saves++
					if c.Password != "private-password" {
						t.Fatal("saved wrong login")
					}
					return nil
				},
				restore: func(admin config.DatabaseConfig) error {
					if admin.User != "" || admin.Password != "" || saves != 1 {
						t.Fatal("backup login reused as restore admin")
					}
					return nil
				},
			}
			err := configureDatabase(context.Background(), bufio.NewReader(strings.NewReader("1\n"+scenario.actions)), &output, config.DatabaseConfig{}, func() (string, error) {
				reads++
				if reads > 1 {
					return "mysql://replacement:private-password@localhost/game", nil
				}
				return "mysql://backup:private-password@localhost/game", nil
			}, setup)
			text := output.String()
			if (err == nil) != scenario.save || (saves == 1) != scenario.save || reads != scenario.reads || inspections != scenario.inspections {
				t.Fatalf("wrong outcome: reads=%d inspections=%d saves=%d err=%v", reads, inspections, saves, err)
			}
			if !strings.Contains(text, "Recheck this same login") || strings.Contains(text, sql+";") == scenario.guidance || strings.Contains(text, "private-password") || strings.Contains(text, "Create a read-only backup user?") || (err != nil && (strings.Contains(err.Error(), sql) || strings.Contains(err.Error(), "private-password"))) {
				t.Fatal("help was not copyable, offered provisioning, or leaked into the returned error")
			}
		})
	}
}
