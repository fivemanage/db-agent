package database

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/go-sql-driver/mysql"
)

const Timeout = 10 * time.Second

type Check struct {
	Name    string
	Passed  bool
	Skipped bool
	Message string
}

type Report struct {
	Checks               []Check
	Driver               string
	Version              string
	ClientHost           string
	Databases            []string
	CanCreateUser        bool
	Administrative       bool
	PartialRevokes       bool
	GrantRulesUnverified bool
	BackupRepair         *BackupGrantHelp `json:"-"`
}

func (r Report) Passed() bool {
	for _, check := range r.Checks {
		if !check.Passed {
			return false
		}
	}

	return len(r.Checks) > 0
}

// Inspect accepts both candidate wizard settings and persisted local settings.
func Inspect(ctx context.Context, settings config.DatabaseConfig) Report {
	return inspectSettings(ctx, settings, false)
}

// InspectSetup can return operator-facing SQL. Only interactive local setup
// should call it; shared diagnostics use Inspect and its identifier-free checks.
func InspectSetup(ctx context.Context, settings config.DatabaseConfig) Report {
	return inspectSettings(ctx, settings, true)
}

func inspectSettings(ctx context.Context, settings config.DatabaseConfig, localHelp bool) Report {
	if err := settings.ValidateConnection(); err != nil {
		return unavailable("Database connectivity", err.Error())
	}

	db, err := openDatabase(settings)
	if err != nil {
		return unavailable("Database connectivity", err.Error())
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()

	// The verified account, schema visibility, and grants must come from the
	// same session, even if a connection is lost during inspection.
	conn, err := db.Conn(ctx)
	if err != nil {
		return inspectionConnectionFailure(err)
	}
	defer conn.Close()
	return inspectSession(ctx, conn, settings, localHelp)
}

func openDatabase(settings config.DatabaseConfig) (*sql.DB, error) {
	return openDatabaseReadTimeout(settings, Timeout)
}

func openDatabaseReadTimeout(settings config.DatabaseConfig, readTimeout time.Duration) (*sql.DB, error) {
	connector, err := databaseConnector(settings, readTimeout, nil)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)

	return db, nil
}

func databaseConnector(settings config.DatabaseConfig, readTimeout time.Duration, verifyConnection func(tls.ConnectionState) error) (driver.Connector, error) {
	if err := settings.TLS.Validate(); err != nil {
		return nil, err
	}

	c := mysql.NewConfig()
	c.User, c.Passwd = settings.User, settings.Password
	host := settings.Host
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	if settings.TLS.Mode == config.TLSVerifyIdentity {
		var err error
		host, err = localTCPHost(host)
		if err != nil {
			return nil, err
		}
		roots, err := databaseRootCAs(settings.TLS.CAFile)
		if err != nil {
			return nil, err
		}
		c.TLS = &tls.Config{RootCAs: roots, ServerName: host, VerifyConnection: verifyConnection}
	}
	c.Net, c.Addr = "tcp", net.JoinHostPort(host, strconv.Itoa(settings.Port))
	c.Timeout, c.ReadTimeout, c.WriteTimeout = Timeout, readTimeout, Timeout
	c.MultiStatements, c.AllowAllFiles, c.InterpolateParams = false, false, false
	// Driver logging can include untrusted server messages. Diagnostics expose
	// only classified errors, never raw errors or the DSN.
	c.Logger = log.New(io.Discard, "", 0)
	connector, err := mysql.NewConnector(c)
	if err != nil {
		return nil, errors.New("invalid local connection settings; check the host, port, and account")
	}

	return connector, nil
}

func unavailable(name, message string) Report {
	r := Report{Checks: []Check{{Name: name, Message: message}}}
	for _, n := range []string{"Database authentication", "Database version", "Database selection", "Required grants"} {
		r.Checks = append(r.Checks, Check{Name: n, Skipped: true, Message: "Complete the database connection check first."})
	}

	return r
}

type databaseInspector interface {
	accountExecutor
	PingContext(context.Context) error
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func inspect(ctx context.Context, db *sql.DB, settings config.DatabaseConfig) Report {
	return inspectSession(ctx, db, settings, false)
}

func inspectionConnectionFailure(err error) Report {
	r := unavailable("Database connectivity", Explain(err))
	var serverErr *mysql.MySQLError
	if errors.As(err, &serverErr) {
		r.Checks[0] = Check{Name: "Database connectivity", Passed: true, Message: "Server reached."}
		r.Checks[1] = Check{Name: "Database authentication", Message: Explain(err)}
	}
	return r
}

func inspectSession(ctx context.Context, db databaseInspector, settings config.DatabaseConfig, localHelp bool) Report {
	if err := db.PingContext(ctx); err != nil {
		return inspectionConnectionFailure(err)
	}

	r := Report{Checks: []Check{
		{Name: "Database connectivity", Passed: true, Message: "Server reached."},
		{Name: "Database authentication", Passed: true, Message: "Local account authenticated."},
	}}
	// Host discovery gates account creation, not use of an existing account.
	r.ClientHost, _ = readClientHost(ctx, db)

	var version string
	if err := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		r.Checks = append(r.Checks, Check{Name: "Database version", Message: Explain(err)})
	} else {
		r.Driver, r.Version = serverVersion(version)
		major, minor := versionNumbers(r.Version)
		supported := (r.Driver == "mysql" && (major > 5 || major == 5 && minor >= 7)) || (r.Driver == "mariadb" && (major > 10 || major == 10 && minor >= 3))
		message := fmt.Sprintf("%s %s", r.Driver, r.Version)
		if !supported {
			message = "Unsupported server version; use MySQL 5.7+ or MariaDB 10.3+."
		}
		r.Checks = append(r.Checks, Check{Name: "Database version", Passed: supported, Message: message})
	}
	mode := readSchemaGrantMode(ctx, db, r.Driver, r.Version)
	r.PartialRevokes, r.GrantRulesUnverified = mode == schemaGrantLiteral, mode == schemaGrantUnknown

	rows, err := db.QueryContext(ctx, "SHOW DATABASES")
	if err != nil && !databaseDiscoveryDenied(err) {
		r.Checks = append(r.Checks, Check{Name: "Database selection", Message: Explain(err)}, Check{Name: "Required grants", Skipped: true, Message: "Resolve database discovery first."})
		return r
	}

	if rows != nil {
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				r.Checks = append(r.Checks, Check{Name: "Database selection", Message: "Cannot read visible databases; check server compatibility."}, Check{Name: "Required grants", Skipped: true, Message: "Resolve database discovery first."})
				return r
			}

			if !systemDatabase(name) {
				r.Databases = append(r.Databases, name)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			r.Checks = append(r.Checks, Check{Name: "Database selection", Message: Explain(err)}, Check{Name: "Required grants", Skipped: true, Message: "Resolve database discovery first."})
			return r
		}
	}

	selection := Check{Name: "Database selection", Passed: true, Message: fmt.Sprintf("%d explicitly selected database(s).", len(settings.Databases))}
	if len(settings.Databases) == 0 {
		selection.Passed = false
		selection.Message = "No database selected; run db-agent configure and confirm the backup scope."
	}

	var denied []string
	scopeVerified := len(settings.Databases) > 0
	for _, name := range settings.Databases {
		if systemDatabase(name) || name == "" {
			selection.Passed, selection.Message = false, "Select application databases only; system databases cannot be backed up by this path."
			scopeVerified = false
			break
		}

		if _, err := db.ExecContext(ctx, "USE "+quoteIdentifier(name)); err != nil {
			selection.Passed, selection.Message = false, Explain(err)
			var dbErr *mysql.MySQLError
			if localHelp && errors.As(err, &dbErr) && dbErr.Number == 1044 {
				// Access denied alone does not establish that a database exists.
				if slices.Contains(r.Databases, name) {
					denied = append(denied, name)
					continue
				}
				r.BackupRepair = &BackupGrantHelp{Guidance: "Ask your database administrator to verify the exact selected database names on this server (some may be hidden or misspelled), and the account matched by CURRENT_USER() over the same local TCP connection. No grant SQL is shown for an unverified scope. For a dedicated backup login without other write, admin, or role privileges, check SELECT, SHOW VIEW, EVENT, and TRIGGER on those databases and routine visibility for this server version."}
			}
			scopeVerified = false
			break
		}
	}

	r.Checks = append(r.Checks, selection)
	if !scopeVerified || r.Driver == "" {
		r.Checks = append(r.Checks, Check{Name: "Required grants", Skipped: true, Message: "Resolve database selection and version first."})
		return r
	}

	// The bare form also reports mandatory roles (MySQL) and PUBLIC or
	// active-role grants (MariaDB); those cannot be used as direct evidence.
	grants, err := queryGrants(ctx, db, "SHOW GRANTS")
	if err != nil {
		r.Checks = append(r.Checks, Check{Name: "Required grants", Message: Explain(err)})
		if localHelp {
			r.BackupRepair = &BackupGrantHelp{Guidance: "Ask your database administrator to verify direct backup privileges on the selected databases and routine visibility for this server version. The agent could not read the account's grants safely."}
		}
		return r
	}

	routine, _ := routineGrant(r.Driver, r.Version)
	verifyScope := settings.Databases
	if r.Driver == "mariadb" || routine == legacyRoutineGrant {
		verifyScope = append(slices.Clone(verifyScope), "mysql")
	}
	if r.Driver == "mariadb" {
		// Unrelated PUBLIC reads and MariaDB's default test-schema PUBLIC grants
		// neither disqualify the account nor count as direct grants.
		grants = slices.DeleteFunc(grants, func(grant string) bool {
			return unrelatedMariaDBPublicGrant(grant, verifyScope)
		})
		if !localHelp && slices.ContainsFunc(grants, mariaDBRoleMembership) {
			// Only an inactive, non-delegable membership is safe to disregard for
			// existing backups. Never use role grants to prove backup access.
			var activeRole sql.NullString
			if err := db.QueryRowContext(ctx, "SELECT CURRENT_ROLE()").Scan(&activeRole); err == nil && !activeRole.Valid {
				grants = slices.DeleteFunc(grants, mariaDBRoleMembership)
			}
		}
	}
	r.CanCreateUser = hasGrant(grants, "CREATE USER", "", "")
	r.Administrative = administrativeGrants(grants, settings.Databases, mode)
	if problem := grantVerificationProblem(grants, verifyScope, mode); problem != "" {
		r.Checks = append(r.Checks, Check{Name: "Required grants", Message: problem})
		if localHelp && !r.CanCreateUser {
			r.BackupRepair = &BackupGrantHelp{Guidance: "No grant SQL is shown while the grant scope or account eligibility is unverified. Use a dedicated backup login without other write, admin, or role privileges."}
		}
		return r
	}
	if localHelp && (r.Administrative || strings.EqualFold(settings.User, "root")) {
		r.Checks = append(r.Checks, Check{Name: "Required grants", Message: "Use a dedicated backup login without data-write, administrative, or out-of-scope EVENT or TRIGGER privileges."})
		return r
	}

	needs := requiredBackupGrantsInMode(grants, settings.Databases, r.Driver, routine, mode)
	missing := needs.messages(r.Driver)
	check := Check{Name: "Required grants", Passed: len(missing) == 0, Message: "Logical dump privileges verified (single-transaction, routines, triggers, events, no tablespaces)."}
	if len(missing) > 0 {
		check.Message = "Missing direct backup privileges: " + strings.Join(missing, ", ") + "."
	}
	r.Checks = append(r.Checks, check)
	if localHelp && (!check.Passed || !selection.Passed) {
		switch {
		case r.PartialRevokes:
			r.BackupRepair = &BackupGrantHelp{Guidance: "MySQL partial_revokes is ON. Ask your DBA to verify a dedicated backup login with exact grants for this setting; do not change the setting for setup."}
		case usesWildcardGrant(grants, verifyScope, mode):
			r.BackupRepair = &BackupGrantHelp{Guidance: "A wildcard grant applies. Adding an exact grant could change which grant matches the schema. Ask your DBA to prepare a dedicated backup login with exact schema grants."}
		default:
			r.BackupRepair = backupGrantHelp(ctx, db, r, settings.User, routine, needs, denied)
		}
	}

	return r
}

func databaseDiscoveryDenied(err error) bool {
	var server *mysql.MySQLError
	return errors.As(err, &server) && (server.Number == 1044 || server.Number == 1142 || server.Number == 1227)
}

func Explain(err error) string {
	if errors.Is(err, mysql.ErrNoTLS) {
		return "Database TLS is required, but the server does not offer it."
	}
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return "Database TLS certificate verification failed; check the CA file and that the certificate covers the loopback IP."
	}

	var dbErr *mysql.MySQLError
	if errors.As(err, &dbErr) {
		switch dbErr.Number {
		case 1045, 1698:
			return "Authentication rejected; check the local username/password and allowed account host. Use a password-authenticated backup account."
		case 1049:
			return "Selected database does not exist; check its name or run db-agent configure again."
		case 1044, 1142, 1143, 1227, 1370:
			return "Insufficient database privileges; ask a local administrator to verify the selected database exists and grant the required backup access. Servers may hide missing databases behind access denied."
		case 1040:
			return "Server connection limit reached; free connections or increase the server limit, then retry."
		default:
			return "Database operation rejected; check server compatibility and the local account grants."
		}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "Database hostname could not be resolved; check database.host (normally 127.0.0.1)."
	}

	if errors.Is(err, syscall.ECONNREFUSED) {
		return "Connection refused; check the host/port and that MySQL or MariaDB is running and listening on TCP."
	}

	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout() {
		return "Database connection timed out; check the host/port, firewall, and server availability."
	}

	if errors.Is(err, context.Canceled) {
		return "Database check canceled; retry when ready."
	}

	return "Database connection failed; check the host/port, server availability, and account settings."
}

func serverVersion(value string) (string, string) {
	driver := "mysql"
	if strings.Contains(strings.ToLower(value), "mariadb") {
		driver = "mariadb"
		value = strings.TrimPrefix(value, "5.5.5-")
	}

	// Only expose the numeric version, not arbitrary server-provided text.
	n := 0
	for n < len(value) && (value[n] >= '0' && value[n] <= '9' || value[n] == '.') {
		n++
	}

	return driver, value[:n]
}

func versionNumbers(version string) (int, int) {
	parts := strings.Split(version, ".")
	major, _ := strconv.Atoi(parts[0])
	minor := 0
	if len(parts) > 1 {
		minor, _ = strconv.Atoi(parts[1])
	}

	return major, minor
}

func systemDatabase(name string) bool {
	switch strings.ToLower(name) {
	case "information_schema", "performance_schema", "mysql", "sys":
		return true
	}

	return false
}

func quoteIdentifier(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}
