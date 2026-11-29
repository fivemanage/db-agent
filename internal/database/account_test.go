package database

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/fivemanage/db-agent/internal/config"
	"github.com/go-sql-driver/mysql"
)

func TestBackupAccountLeastPrivilegeSQL(t *testing.T) {
	for _, test := range []struct{ driver, version, routine string }{
		{"mysql", "5.7.44", "SELECT ON `mysql`.`proc`"},
		{"mysql", "8.0.20", "SHOW_ROUTINE ON *.*"},
		{"mysql", "8.4.0", "SHOW_ROUTINE ON *.*"},
		{"mariadb", "10.3.39", "SELECT ON `mysql`.`proc`"},
		{"mariadb", "11.2.1", "SELECT ON `mysql`.`proc`"},
		{"mariadb", "11.3.0", "SHOW CREATE ROUTINE ON `game\\_db`.*"},
	} {
		t.Run(test.driver+test.version, func(t *testing.T) {
			sql, err := BackupAccountSQL(test.driver, test.version, []string{"game_db", "game_db", "other`%db"})
			wantLen := 4
			if strings.HasPrefix(test.routine, "SHOW CREATE ROUTINE") {
				wantLen = 5
			}
			if err != nil || len(sql) != wantLen {
				t.Fatalf("SQL: %v, error: %v", sql, err)
			}
			if sql[1] != "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `game\\_db`.* TO "+backupAccount || sql[2] != "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `other``\\%db`.* TO "+backupAccount || sql[3] != "GRANT "+test.routine+" TO "+backupAccount {
				t.Fatalf("unexpected grants: %v", sql)
			}
			routine, err := routineGrant(test.driver, test.version)
			if err != nil {
				t.Fatal(err)
			}
			if missing := requiredBackupGrants(sql[1:], []string{"game_db", "other`%db"}, test.driver, routine).messages(test.driver); len(missing) != 0 {
				t.Fatalf("generated grants do not satisfy diagnostics: %v", missing)
			}
		})
	}
	if _, err := BackupAccountSQL("mysql", "8.0.19", []string{"game"}); err == nil {
		t.Fatal("requested unavailable least-privilege routine grant")
	}
	for _, scope := range [][]string{nil, {"mysql"}, {"game\nDROP USER"}} {
		if _, err := BackupAccountSQL("mysql", "8.4.0", scope); err == nil {
			t.Fatal("unsafe scope accepted")
		}
	}
}

func TestProvisionAccountPersistenceAndRollback(t *testing.T) {
	for _, failure := range []string{"", "create", "grant", "schema denied", "routine denied", "persist", "cleanup"} {
		t.Run(failure, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			statements, err := LocalBackupAccountSQL("mariadb", "11.7.2", []string{"game_db"}, "127.0.0.1", "localhost")
			if err != nil {
				t.Fatal(err)
			}
			rawErr := errors.New("raw-admin-secret and generated-password")
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("root@localhost"))
			create := mock.ExpectExec("^CREATE USER 'db_agent_backup'@'localhost' IDENTIFIED BY '[0-9a-f]{64}'$")
			if failure == "create" {
				create.WillReturnError(rawErr)
			} else {
				create.WillReturnResult(sqlmock.NewResult(0, 0))
				for i, statement := range statements[1:] {
					grant := mock.ExpectExec("^" + regexp.QuoteMeta(statement) + "$")
					if failure == "grant" && i == 0 {
						grant.WillReturnError(rawErr)
						break
					}
					if (failure == "schema denied" && i == 0) || (failure == "routine denied" && i == 1) {
						grant.WillReturnError(&mysql.MySQLError{Number: 1044, Message: rawErr.Error()})
						break
					}
					grant.WillReturnResult(sqlmock.NewResult(0, 0))
				}
				if failure != "" {
					drop := mock.ExpectExec("^" + regexp.QuoteMeta("DROP USER "+backupAccount) + "$")
					if failure == "cleanup" {
						drop.WillReturnError(rawErr)
					} else {
						drop.WillReturnResult(sqlmock.NewResult(0, 0))
					}
				}
			}
			persisted := false
			admin := config.DatabaseConfig{Host: "127.0.0.1", Port: 3307, User: "root", Password: "raw-admin-secret", Databases: []string{"game_db"}}
			err = provisionAccount(context.Background(), db, admin, "mariadb", "11.7.2", "localhost", statements, func(c config.DatabaseConfig) error {
				persisted = true
				if c.User != "db_agent_backup" || c.Password == admin.Password || len(c.Password) != 64 || c.Databases[0] != "game_db" {
					t.Fatal("admin credentials passed to persistence or scope changed")
				}
				if failure == "persist" || failure == "cleanup" {
					return errors.New("private config could not be saved")
				}
				return nil
			})
			if (err == nil) != (failure == "") {
				t.Fatalf("unexpected result: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "raw-admin-secret") {
				t.Fatal("raw DB error leaked")
			}
			switch failure {
			case "schema denied", "routine denied":
				permission := "SELECT, SHOW VIEW, EVENT, and TRIGGER on the selected database"
				if failure == "routine denied" {
					permission = "SHOW CREATE ROUTINE on the selected database"
				}
				for _, want := range []string{permission, "WITH GRANT OPTION", "port 3307", "removed the user it just created", "db-agent configure", "don't need a new setup token"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("missing %q in grant guidance: %v", want, err)
					}
				}
			case "grant":
				if strings.Contains(err.Error(), "WITH GRANT OPTION") {
					t.Fatal("unclassified error was treated as a permissions problem")
				}
			}
			if persisted != (failure == "" || failure == "persist" || failure == "cleanup") {
				t.Fatal("persistence called after failed SQL")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalTCPAccountSQL(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		statements, err := LocalBackupAccountSQL("mysql", "8.4.0", []string{"game_db"}, host, host)
		if err != nil || len(statements) != 3 {
			t.Fatalf("local plan failed: %v", err)
		}
		account := "'db_agent_backup'@'" + host + "'"
		if statements[0] != "CREATE USER "+account+" IDENTIFIED BY '<generated password>'" || statements[1] != "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `game\\_db`.* TO "+account {
			t.Fatal("TCP identity not scoped to observed client host and database")
		}
	}
	if _, err := LocalBackupAccountSQL("mysql", "8.4.0", []string{"game"}, "remote.example", "127.0.0.1"); err == nil {
		t.Fatal("remote backup identity accepted")
	}
}

func TestObservedClientHostAccountSQL(t *testing.T) {
	for _, test := range []struct {
		name, destination, observed string
	}{
		{"Docker IPv4 bridge", "localhost", "172.19.0.1"},
		{"IPv6 bridge", "::1", "fd00::1"},
		{"resolved client", "127.0.0.1", "docker-host.example"},
		{"native resolved IPv4", "127.0.0.1", "localhost"},
		{"native resolved IPv6", "::1", "localhost"},
		{"native numeric IPv4", "localhost", "127.0.0.1"},
		{"native numeric IPv6", "localhost", "::1"},
		{"different loopback source", "127.0.0.1", "127.0.0.2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			statements, err := LocalBackupAccountSQL("mariadb", "11.4.13", []string{"es_extended"}, test.destination, test.observed)
			if err != nil {
				t.Fatal(err)
			}
			if len(statements) != 3 {
				t.Fatalf("unexpected identity count: %v", statements)
			}
			account := "'db_agent_backup'@'" + test.observed + "'"
			if statements[0] != "CREATE USER "+account+" IDENTIFIED BY '<generated password>'" ||
				statements[1] != "GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `es\\_extended`.* TO "+account ||
				statements[2] != "GRANT SHOW CREATE ROUTINE ON `es\\_extended`.* TO "+account {
				t.Fatalf("plan did not restrict grants to the observed host and schema: %v", statements)
			}
		})
	}
	for _, host := range []string{"", "%", "172.19.%", "172.19.0.0/16", "host_name", "host' OR '1'='1", "host\\name", "host\nname", "::1%eth0", "0.0.0.0", "::", "ff02::1", "-host", "host-", "host..example"} {
		if _, err := LocalBackupAccountSQL("mysql", "8.4.0", []string{"game"}, "localhost", host); err == nil {
			t.Fatalf("unsafe client host accepted: %q", host)
		}
	}
}

func TestProvisionBridgeAccountPersistenceAndRollback(t *testing.T) {
	for _, failure := range []string{"", "create", "grant", "persist", "cleanup"} {
		t.Run(failure, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			admin := config.DatabaseConfig{Host: "localhost", Port: 3306, User: "root", Password: "private-admin-password", Databases: []string{"game_db"}}
			statements, err := LocalBackupAccountSQL("mariadb", "11.4.13", admin.Databases, admin.Host, "172.19.0.1")
			if err != nil {
				t.Fatal(err)
			}
			mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("root@172.19.0.1"))
			rawErr := errors.New("private-admin-password generated-password")
			for i, statement := range statements {
				pattern := strings.ReplaceAll(regexp.QuoteMeta(statement), regexp.QuoteMeta("<generated password>"), "[0-9a-f]{64}")
				expected := mock.ExpectExec("^" + pattern + "$")
				if failure == "create" && i == 0 || failure == "grant" && i == 1 {
					expected.WillReturnError(rawErr)
					break
				}
				expected.WillReturnResult(sqlmock.NewResult(0, 0))
			}
			if failure != "" && failure != "create" {
				drop := mock.ExpectExec("^" + regexp.QuoteMeta("DROP USER 'db_agent_backup'@'172.19.0.1'") + "$")
				if failure == "cleanup" {
					drop.WillReturnError(rawErr)
				} else {
					drop.WillReturnResult(sqlmock.NewResult(0, 0))
				}
			}
			saved := false
			err = provisionAccount(context.Background(), db, admin, "mariadb", "11.4.13", "172.19.0.1", statements, func(c config.DatabaseConfig) error {
				saved = true
				if c.Host != "127.0.0.1" || c.Port != admin.Port || c.User != "db_agent_backup" || c.Password == admin.Password || len(c.Password) != 64 {
					t.Fatal("backup settings lost the local destination or reused admin credentials")
				}
				if failure == "persist" || failure == "cleanup" {
					return errors.New("private config could not be saved")
				}
				return nil
			})
			if (err == nil) != (failure == "") || saved != (failure == "" || failure == "persist" || failure == "cleanup") {
				t.Fatalf("unexpected provisioning outcome: saved=%t err=%v", saved, err)
			}
			if err != nil && strings.Contains(err.Error(), "private-admin-password") {
				t.Fatal("raw DB error leaked")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestProvisionRequiresApprovedClientHost(t *testing.T) {
	for _, test := range []struct {
		name, identity, want string
		err                  error
	}{
		{"changed bridge address", "root@172.20.0.1", "client host changed after SQL approval", nil},
		{"unsafe response", "root@never-print-this'%", "safe exact client host", nil},
		{"discovery failed", "", "could not determine", errors.New("never-print-this")},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			query := mock.ExpectQuery("SELECT USER")
			if test.err != nil {
				query.WillReturnError(test.err)
			} else {
				query.WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow(test.identity))
			}
			statements, err := LocalBackupAccountSQL("mysql", "8.4.0", []string{"game"}, "localhost", "172.19.0.1")
			if err != nil {
				t.Fatal(err)
			}
			err = provisionAccount(context.Background(), db, config.DatabaseConfig{Host: "localhost"}, "mysql", "8.4.0", "172.19.0.1", statements, func(config.DatabaseConfig) error {
				t.Fatal("unapproved host reached persistence")
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "never-print-this") {
				t.Fatalf("host change or unsafe response was not rejected safely: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExistingTCPIdentityIsNotAlteredOrRemoved(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statements, err := LocalBackupAccountSQL("mysql", "8.4.0", []string{"game"}, "127.0.0.1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("root@127.0.0.1"))
	expectPartialRevokes(mock, false)
	mock.ExpectExec("^CREATE USER 'db_agent_backup'@'127.0.0.1' IDENTIFIED BY '[0-9a-f]{64}'$").WillReturnError(errors.New("already exists"))
	err = provisionAccount(context.Background(), db, config.DatabaseConfig{Host: "127.0.0.1"}, "mysql", "8.4.0", "127.0.0.1", statements, func(config.DatabaseConfig) error { t.Fatal("persistence called for failed TCP creation"); return nil })
	if err == nil {
		t.Fatal("existing TCP identity creation accepted")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreatedTCPAccountRollsBackWhenVerificationFails(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statements, err := LocalBackupAccountSQL("mysql", "8.4.0", []string{"game"}, "127.0.0.1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery("SELECT USER").WillReturnRows(sqlmock.NewRows([]string{"user"}).AddRow("root@127.0.0.1"))
	expectPartialRevokes(mock, false)
	for _, statement := range statements {
		if strings.HasPrefix(statement, "CREATE USER ") {
			pattern := strings.ReplaceAll(regexp.QuoteMeta(statement), regexp.QuoteMeta("<generated password>"), "[0-9a-f]{64}")
			mock.ExpectExec("^" + pattern + "$").WillReturnResult(sqlmock.NewResult(0, 0))
		} else {
			mock.ExpectExec("^" + regexp.QuoteMeta(statement) + "$").WillReturnResult(sqlmock.NewResult(0, 0))
		}
	}
	mock.ExpectExec("^" + regexp.QuoteMeta("DROP USER 'db_agent_backup'@'127.0.0.1'") + "$").WillReturnResult(sqlmock.NewResult(0, 0))
	err = provisionAccount(context.Background(), db, config.DatabaseConfig{Host: "127.0.0.1"}, "mysql", "8.4.0", "127.0.0.1", statements, func(config.DatabaseConfig) error { return errors.New("verification failed") })
	if err == nil {
		t.Fatal("failed verification accepted")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAdministrativeCredentialsAreConservativelyIdentified(t *testing.T) {
	for _, grant := range []string{
		"GRANT ALL PRIVILEGES ON *.* TO 'admin'@'localhost'",
		"GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO 'admin'@'localhost'",
		"GRANT FILE ON *.* TO 'admin'@'localhost'",
		"GRANT SELECT ON `game`.* TO 'admin'@'localhost' WITH GRANT OPTION",
		"GRANT `admin_role`@`%` TO 'user'@'localhost'",
		"GRANT ALL PRIVILEGES ON `game`.* TO 'user'@'localhost'",
		"GRANT UPDATE ON `game`.* TO 'user'@'localhost'",
		"GRANT INSERT ON `game`.`players` TO 'user'@'localhost'",
		"GRANT EXECUTE ON PROCEDURE `game`.`change_data` TO 'user'@'localhost'",
		"GRANT EVENT ON `other`.* TO 'user'@'localhost'",
		"GRANT TRIGGER ON `game%`.* TO 'user'@'localhost'",
		"GRANT INSERT ON `game`.* TO PUBLIC",
	} {
		if !administrativeGrants([]string{grant}, []string{"game"}, schemaGrantPatterns) {
			t.Fatal("potentially administrative credentials treated as a backup account")
		}
	}
	grants := []string{
		"GRANT USAGE ON *.* TO 'backup'@'localhost'",
		"GRANT SELECT, SHOW VIEW, EVENT, TRIGGER ON `game`.* TO 'backup'@'localhost'",
		"GRANT SHOW_ROUTINE ON *.* TO 'backup'@'localhost'",
		"GRANT SELECT ON `mysql`.`proc` TO 'backup'@'localhost'",
	}
	if administrativeGrants(grants, []string{"game"}, schemaGrantPatterns) {
		t.Fatal("documented backup privileges classified as administrative")
	}
}
