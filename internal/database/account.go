package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/go-sql-driver/mysql"
)

const backupAccount = "'db_agent_backup'@'localhost'"
const backupPasswordPlaceholder = "<generated password>"
const mysqlRoutineGrant = "SHOW_ROUTINE ON *.*"
const mariadbScopedRoutineGrant = "SHOW CREATE ROUTINE"
const legacyRoutineGrant = "SELECT ON `mysql`.`proc`"

// BackupAccountSQL previews operations without generating or revealing a
// password. Execution substitutes a CSPRNG-generated hex password.
func BackupAccountSQL(driver, version string, databases []string) ([]string, error) {
	return backupAccountSQL(driver, version, databases, backupAccount)
}

func backupAccountSQL(driver, version string, databases []string, account string) ([]string, error) {
	if len(databases) == 0 {
		return nil, errors.New("confirm at least one application database before creating an account")
	}
	for _, name := range databases {
		if name == "" || systemDatabase(name) || strings.ContainsFunc(name, unicode.IsControl) {
			return nil, errors.New("scoped account requires application database names without control characters")
		}
	}
	routine, err := routineGrant(driver, version)
	if err != nil {
		return nil, err
	}
	grants := requiredBackupGrants(nil, databases, driver, routine).statements(account, routine)
	return append([]string{"CREATE USER " + account + " IDENTIFIED BY '" + backupPasswordPlaceholder + "'"}, grants...), nil
}

func routineGrant(driver, version string) (string, error) {
	parts := strings.Split(version, ".")
	versionErr := errors.New("confirm the exact server version (major.minor.patch) before generating grants")
	if len(parts) != 3 || strings.ContainsFunc(version, func(r rune) bool { return (r < '0' || r > '9') && r != '.' }) {
		return "", versionErr
	}
	major, majorErr := strconv.Atoi(parts[0])
	minor, minorErr := strconv.Atoi(parts[1])
	patch, patchErr := strconv.Atoi(parts[2])
	if majorErr != nil || minorErr != nil || patchErr != nil {
		return "", versionErr
	}

	switch {
	case driver == "mysql" && (major > 8 || major == 8 && (minor > 0 || patch >= 20)):
		return mysqlRoutineGrant, nil
	case driver == "mysql" && major == 5 && minor == 7:
		return legacyRoutineGrant, nil
	case driver == "mariadb" && (major > 11 || major == 11 && minor >= 3):
		return mariadbScopedRoutineGrant, nil
	case driver == "mariadb" && (major > 10 || major == 10 && minor >= 3):
		return legacyRoutineGrant, nil
	default:
		return "", errors.New("no least-privilege routine grant template for this server version; ask your database administrator about using a supported version")
	}
}

// LocalBackupAccountSQL creates one identity for the client host seen by the
// server, which can be a bridge address for a containerized database.
func LocalBackupAccountSQL(driver, version string, databases []string, host, clientHost string) ([]string, error) {
	if _, err := localTCPHost(host); err != nil {
		return nil, err
	}
	if err := validateClientHost(clientHost); err != nil {
		return nil, err
	}
	return backupAccountSQL(driver, version, databases, "'db_agent_backup'@'"+clientHost+"'")
}

func readClientHost(ctx context.Context, db accountExecutor) (string, error) {
	var identity string
	// CURRENT_USER() is the matched account (possibly @%), not the client host.
	if err := db.QueryRowContext(ctx, "SELECT USER()").Scan(&identity); err != nil {
		return "", errors.New("could not determine the database's client host; use an existing backup account or retry the connection check")
	}
	host := ""
	if at := strings.LastIndexByte(identity, '@'); at >= 0 {
		host = identity[at+1:]
	}
	if err := validateClientHost(host); err != nil {
		return "", err
	}
	return host, nil
}

func validateClientHost(host string) error {
	invalid := errors.New("the database did not report a safe exact client host; use an existing backup account or ask a local administrator to inspect the connection")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() {
			return invalid
		}
		return nil
	}
	if host == "" || len(host) > 253 {
		return invalid
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return invalid
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return invalid
			}
		}
	}
	return nil
}

func localTCPHost(host string) (string, error) {
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1", nil
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.Equal(net.ParseIP("127.0.0.1")) || ip.Equal(net.ParseIP("::1"))) {
		return ip.String(), nil
	}
	return "", errors.New("setup connects only to a database on this machine; use localhost, 127.0.0.1, or ::1")
}

// Database-level GRANT patterns interpret _ and % as wildcards even in quoted
// identifiers. Escaping them prevents access to similarly named schemas.
func quoteGrantIdentifier(name string) string {
	name = strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`).Replace(name)
	return quoteIdentifier(name)
}

type accountExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// ProvisionBackupAccount never alters an existing account. The callback must
// verify and persist the generated backup credentials, not the admin settings.
// The server must still report the client host used in the approved SQL preview.
// On failure, only identities successfully created by this call are removed.
func ProvisionBackupAccount(ctx context.Context, admin config.DatabaseConfig, driver, version, clientHost string, persist func(config.DatabaseConfig) error) error {
	if err := ValidateSetupConnection(admin); err != nil {
		return err
	}
	statements, err := LocalBackupAccountSQL(driver, version, admin.Databases, admin.Host, clientHost)
	if err != nil {
		return err
	}
	db, err := openDatabase(admin)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return errors.New("could not connect with the temporary admin login; no accounts were created")
	}
	defer conn.Close()
	var observedVersion string
	if err := conn.QueryRowContext(ctx, "SELECT VERSION()").Scan(&observedVersion); err != nil {
		return errors.New("could not confirm the database server version; no accounts were created")
	}
	if observedDriver, numeric := serverVersion(observedVersion); observedDriver != driver || numeric != version {
		return errors.New("the database server changed after account approval; no accounts were created; retry setup")
	}
	return provisionAccount(ctx, conn, admin, driver, version, clientHost, statements, persist)
}

func provisionAccount(ctx context.Context, db accountExecutor, admin config.DatabaseConfig, driver, version, clientHost string, statements []string, persist func(config.DatabaseConfig) error) error {
	observedHost, err := readClientHost(ctx, db)
	if err != nil {
		return err
	}
	if observedHost != clientHost {
		return errors.New("the database's client host changed after SQL approval; no accounts were created; retry setup to approve the current host")
	}
	if readSchemaGrantMode(ctx, db, driver, version) != schemaGrantPatterns {
		return errors.New("cannot confirm supported schema-grant rules (MySQL partial_revokes must be OFF); no account was created; ask your DBA for an existing dedicated backup login without changing the server setting")
	}

	var password [32]byte
	if _, err := rand.Read(password[:]); err != nil {
		return fmt.Errorf("generate backup password: %w", err)
	}
	candidate := admin
	candidate.Driver, candidate.User, candidate.Password = driver, "db_agent_backup", hex.EncodeToString(password[:])
	candidate.Host, _ = localTCPHost(admin.Host)
	var created []string
	var failure error
	for _, statement := range statements {
		account, isCreate := strings.CutPrefix(statement, "CREATE USER ")
		if isCreate {
			account, _, _ = strings.Cut(account, " IDENTIFIED BY ")
			statement = "CREATE USER " + account + " IDENTIFIED BY '" + candidate.Password + "'"
		}
		if _, err := db.ExecContext(ctx, statement); err != nil {
			if isCreate {
				// A lost response may mean CREATE succeeded. Never drop this
				// identity unless this call positively knows it created it.
				failure = errors.New("could not create the approved db_agent_backup account; check CREATE USER privileges and whether an account already exists. Existing accounts are never changed; use an existing backup account or ask a local administrator to inspect it")
			} else {
				failure = backupGrantError(err, statement, admin.Port)
			}
			break
		}
		if isCreate {
			created = append(created, account)
		}
	}
	if failure == nil {
		failure = persist(candidate)
	}
	if failure == nil {
		return nil
	}
	if len(created) == 0 {
		return failure
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), Timeout)
	defer cancel()
	var incomplete bool
	for i := len(created) - 1; i >= 0; i-- {
		if _, err := db.ExecContext(cleanup, "DROP USER "+created[i]); err != nil {
			incomplete = true
		}
	}
	if incomplete {
		return fmt.Errorf("%w. The agent couldn't remove the new db_agent_backup user. Ask your database admin to check that user before retrying", failure)
	}
	return fmt.Errorf("%w. The agent removed the user it just created. Once the issue is fixed, run db-agent configure again. You don't need a new setup token", failure)
}

func backupGrantError(err error, statement string, port int) error {
	permission := "SELECT, SHOW VIEW, EVENT, and TRIGGER on the selected database"
	switch {
	case strings.HasPrefix(statement, "GRANT SHOW CREATE ROUTINE ON "):
		permission = "SHOW CREATE ROUTINE on the selected database (to read stored procedure and function definitions)"
	case strings.HasPrefix(statement, "GRANT SHOW_ROUTINE ON *.* TO "):
		permission = "SHOW_ROUTINE on *.* (to read stored procedure and function definitions)"
	case strings.HasPrefix(statement, "GRANT SELECT ON `mysql`.`proc` TO "):
		permission = "SELECT on mysql.proc (to read stored procedure and function definitions)"
	}

	// Server error text can contain credentials. Only the numeric code and
	// the description of the agent's own grant may be shown in setup.
	var dbErr *mysql.MySQLError
	if errors.As(err, &dbErr) {
		switch dbErr.Number {
		case 1044, 1045, 1142, 1143, 1227:
			return fmt.Errorf("your setup login couldn't give the backup user %s (database error %d). Ask your database admin to give your setup login those permissions WITH GRANT OPTION on port %d, or use a different admin login for setup", permission, dbErr.Number, port)
		default:
			return fmt.Errorf("the database rejected %s for the backup user (database error %d). Share this error number with your database admin and ask them to check the server logs", permission, dbErr.Number)
		}
	}
	return fmt.Errorf("couldn't finish giving the backup user %s. Check that the database is running on port %d and try again", permission, port)
}
