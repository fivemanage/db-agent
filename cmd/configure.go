package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/fivemanage/db-agent/internal/database"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var configureKeyOnly bool
var configureRestoreAccess bool

var configureCmd = &cobra.Command{
	Use:   "configure",
	Short: "Manage local database settings and dashboard restore access",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		settings, err := config.LoadDiagnostic(configPath)
		if err != nil {
			return err
		}
		input := bufio.NewReader(cmd.InOrStdin())
		if configureRestoreAccess {
			return configureLocalRestoreAccess(cmd, input, settings)
		}

		if err := settings.ValidateAgent(); err != nil {
			return err
		}

		if configureKeyOnly {
			newSetupOutput(cmd.OutOrStdout()).title("Recovery key", "Confirm you have a copy of your recovery key.")
			newSetupOutput(cmd.OutOrStdout()).warn("Turn off terminal recording first. A new recovery key is shown once.")
			return configureRecoveryKey(cmd, config.ResolvePath(configPath))
		}

		if settings.Database.Validate() == nil && len(settings.Database.Databases) > 0 {
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return errors.New("configure requires an interactive terminal; existing settings are preserved")
			}
			choice, err := promptConfigureAction(input, cmd.OutOrStdout(), settings)
			if err != nil {
				return err
			}
			switch choice {
			case "1":
			case "2":
				return configureLocalRestoreAccess(cmd, input, settings)
			case "3":
				if !settings.Encryption.KeyAcknowledged {
					showDashboardSetupNextStep(newSetupOutput(cmd.OutOrStdout()))
				}
				return nil
			default:
				return errors.New("select 1, 2, or 3; existing settings are preserved")
			}
		}

		newSetupOutput(cmd.OutOrStdout()).title("Database connection", "Your database login stays on this machine.")
		if err := configureLocalDatabase(cmd, input, settings.Database, false); err != nil {
			return err
		}
		view := newSetupOutput(cmd.OutOrStdout())
		if !settings.Encryption.KeyAcknowledged {
			showDashboardSetupNextStep(view)
		} else {
			view.note("Run db-agent test to check the full setup.")
		}
		return nil
	},
}

func promptConfigureAction(input *bufio.Reader, output io.Writer, settings config.Config) (string, error) {
	view := newSetupOutput(output)
	view.title("Agent settings", "Choose what to change. Other settings stay unchanged.")
	view.info("Saved database connection: " + describeConnection(settings.Database))
	if settings.Restore.Authorized {
		view.note("Dashboard restore authorization is saved. Access will be checked when you configure restores.")
	} else {
		view.note("Dashboard restores are not enabled.")
	}
	view.note("1  Change database connection")
	view.note("2  Enable or repair dashboard restores")
	view.note("3  Cancel")
	return prompt(input, output, "Choose", "3")
}

func configureLocalDatabase(cmd *cobra.Command, input *bufio.Reader, previous config.DatabaseConfig, dashboardRestores bool) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("configure requires an interactive terminal for hidden password input; alternatively edit database settings in the private config file")
	}

	setup := databaseSetup{
		inspect:   database.InspectSetup,
		provision: database.ProvisionBackupAccount,
		save:      func(candidate config.DatabaseConfig) error { return config.SaveDatabase(configPath, candidate) },
	}
	if dashboardRestores {
		setup.restore = func(admin config.DatabaseConfig) error {
			return configureInstallRestoreAccess(cmd, input, admin)
		}
	}
	return configureDatabase(cmd.Context(), input, cmd.OutOrStdout(), previous, func() (string, error) {
		password, err := term.ReadPassword(int(os.Stdin.Fd()))
		return string(password), err
	}, setup)
}

type databaseSetup struct {
	inspect   func(context.Context, config.DatabaseConfig) database.Report
	provision func(context.Context, config.DatabaseConfig, string, string, string, func(config.DatabaseConfig) error) error
	save      func(config.DatabaseConfig) error
	restore   func(config.DatabaseConfig) error
}

var (
	errChangeBackupLogin   = errors.New("change backup login")
	errCancelDatabaseSetup = errors.New("configuration canceled; no settings were changed")
)

func configureDatabase(ctx context.Context, input *bufio.Reader, output io.Writer, previous config.DatabaseConfig, readSecret func() (string, error), setup databaseSetup) error {
	view := newSetupOutput(output)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		candidate, err := promptDatabaseConnection(input, output, previous, readSecret)
		var provisioned bool
		if err == nil {
			provisioned, err = setupDatabase(ctx, input, output, candidate, setup)
		}

		if ctx.Err() != nil {
			return fmt.Errorf("setup canceled: %w; enrollment and existing config/key are preserved", ctx.Err())
		}
		if err == nil {
			if setup.restore != nil {
				var admin config.DatabaseConfig
				if provisioned {
					admin = candidate
				}
				return setup.restore(admin)
			}
			return nil
		}
		if errors.Is(err, errChangeBackupLogin) {
			continue
		}
		if errors.Is(err, errCancelDatabaseSetup) {
			return fmt.Errorf("%w; enrollment and existing config/key are preserved; resume with db-agent configure", err)
		}

		view.fail(sentence(err.Error()))
		retry, inputErr := confirm(input, output, "Try again?", true)
		if inputErr != nil || !retry {
			return fmt.Errorf("%w; enrollment and existing config/key are preserved; resume with db-agent configure", err)
		}
	}
}

func setupDatabase(ctx context.Context, input *bufio.Reader, output io.Writer, candidate config.DatabaseConfig, setup databaseSetup) (bool, error) {
	view := newSetupOutput(output)
	report, rechecked, err := inspectBackupLogin(ctx, input, output, candidate, setup.inspect)
	if err != nil {
		return false, err
	}

	// Backup grants may be missing on an admin account, but connectivity,
	// version and the selected schema must pass before any SQL changes.
	if len(report.Checks) < 4 || !checksPassed(report.Checks[:4]) {
		printFailedChecks(output, report.Checks)
		return false, fmt.Errorf("couldn't connect to %s; nothing was changed", describeConnection(candidate))
	}
	view.ok(fmt.Sprintf("Connected to %s %s (%s)", serverName(report.Driver), displayText(report.Version), describeConnection(candidate)))

	candidate.Driver = report.Driver
	if report.CanCreateUser && !rechecked {
		_, planErr := database.LocalBackupAccountSQL(report.Driver, report.Version, candidate.Databases, candidate.Host, report.ClientHost)
		if report.PartialRevokes || report.GrantRulesUnverified {
			view.warn("Can't create a backup user automatically without verified schema-grant rules (MySQL partial_revokes must be OFF). Ask your DBA for a dedicated backup login; do not change the setting for setup.")
		} else if planErr != nil {
			view.warn(fmt.Sprintf("Can't create a backup user automatically: %v", planErr))
		} else {
			view.note("This is an admin login. We'll use it once to create a read-only backup user and never save it.")
			create, err := confirm(input, output, "Create a read-only backup user?", true)
			if err != nil {
				return false, err
			}
			if create {
				return true, createBackupAccount(ctx, output, candidate, report, setup)
			}
		}
	}

	if report.Administrative || report.CanCreateUser || strings.EqualFold(candidate.User, "root") {
		if rechecked {
			return false, errors.New("this login has administrative access and won't be saved for backups. Use a dedicated backup login with only backup privileges")
		}
		if !report.CanCreateUser {
			printFailedChecks(output, report.Checks[4:])
			return false, errors.New("this login may have data-write, administrative, role-based, or out-of-scope access and won't be saved for backups. Use a dedicated backup login with direct grants, or ask your database administrator for a one-time setup login that can create users and grant permissions")
		}
		return false, errors.New("this admin login won't be saved for backups. Use a dedicated backup login, or approve one-time account creation when available")
	}

	if candidate.Password == "" {
		return false, errors.New("saved backup logins require a password; let setup create a backup user, or use a password-protected backup login")
	}

	if !report.Passed() {
		printFailedChecks(output, report.Checks)
		return false, errors.New("this login is missing backup permissions; ask your database administrator to grant them, then try again")
	}

	use, err := confirm(input, output, "Use this login for backups? It's saved on this machine only.", false)
	if err != nil {
		return false, err
	}
	if !use {
		return false, errCancelDatabaseSetup
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := setup.save(candidate); err != nil {
		return false, err
	}

	view.ok("Backup login saved")
	return false, nil
}

func createBackupAccount(ctx context.Context, output io.Writer, admin config.DatabaseConfig, report database.Report, setup databaseSetup) error {
	view := newSetupOutput(output)
	var failed []database.Check
	stop := view.spin("Creating the backup user")
	err := setup.provision(ctx, admin, report.Driver, report.Version, report.ClientHost, func(backup config.DatabaseConfig) error {
		verified := setup.inspect(ctx, backup)
		if !verified.Passed() || verified.Administrative {
			failed = verified.Checks
			return errors.New("generated account could not be verified; no database settings were saved")
		}

		if err := ctx.Err(); err != nil {
			return err
		}

		return setup.save(backup)
	})
	stop()
	printFailedChecks(output, failed)
	if err != nil {
		return err
	}

	view.ok("Read-only backup user created")
	return nil
}

func describeConnection(candidate config.DatabaseConfig) string {
	names := make([]string, len(candidate.Databases))
	for i, name := range candidate.Databases {
		names[i] = displayText(name)
	}

	return fmt.Sprintf("%s@%s:%d/%s", displayText(candidate.User), displayText(candidate.Host), candidate.Port, strings.Join(names, ","))
}

func sentence(message string) string {
	first, size := utf8.DecodeRuneInString(message)
	if size == 0 {
		return message
	}

	return string(unicode.ToUpper(first)) + message[size:]
}

func serverName(driver string) string {
	switch driver {
	case "mariadb":
		return "MariaDB"
	case "mysql":
		return "MySQL"
	default:
		return displayText(driver)
	}
}

func promptDatabaseConnection(input *bufio.Reader, output io.Writer, previous config.DatabaseConfig, readSecret func() (string, error)) (config.DatabaseConfig, error) {
	view := newSetupOutput(output)
	var mode string
	var err error
	for {
		view.info("How should we connect to your database?")
		view.note("1  Paste a database connection string")
		view.note("2  Enter the details manually")
		view.note("?  Need help choosing a database login?")
		mode, err = prompt(input, output, "Choose", "1")
		if err != nil {
			return config.DatabaseConfig{}, err
		}
		if mode != "?" {
			break
		}
		showBackupAccountHelp(view)
	}

	var candidate config.DatabaseConfig
	switch mode {
	case "1":
		view.ask("Connection string", "hidden")
		secret, readErr := readSecret()
		fmt.Fprintln(output)
		if readErr != nil {
			return config.DatabaseConfig{}, errors.New("cannot read connection string from terminal")
		}
		parsed, err := database.ParseConnection(secret)
		if err != nil {
			return config.DatabaseConfig{}, err
		}
		candidate = parsed.Database
		if candidate.TLS.Mode == config.TLSVerifyIdentity {
			view.note("SSL is required. Use the PEM CA certificate that verifies your database server's loopback IP.")
			fallback := ""
			if previous.TLS.Mode == config.TLSVerifyIdentity {
				fallback = previous.TLS.CAFile
			}
			candidate.TLS.CAFile, err = prompt(input, output, "Absolute path to the CA certificate file", fallback)
			if err != nil {
				return config.DatabaseConfig{}, err
			}
		}
		if parsed.IgnoredConnectionLimit {
			view.note("Ignoring connectionLimit: it only controls your game's connection pool.")
		}
	case "2":
		candidate, err = promptConnection(input, output, previous, readSecret)
		if err == nil {
			fallback := ""
			if len(previous.Databases) == 1 {
				fallback = previous.Databases[0]
			}
			var name string
			name, err = prompt(input, output, "Database name", fallback)
			candidate.Databases = []string{name}
		}
	default:
		err = errors.New("select connection input 1 or 2, or ? for backup account help")
	}

	if err != nil {
		return config.DatabaseConfig{}, err
	}
	if err := database.ValidateSetupConnection(candidate); err != nil {
		return config.DatabaseConfig{}, err
	}

	return candidate, nil
}

func affirmative(value string) bool {
	return strings.EqualFold(value, "y") || strings.EqualFold(value, "yes")
}

func promptConnection(input *bufio.Reader, output io.Writer, candidate config.DatabaseConfig, readSecret func() (string, error)) (config.DatabaseConfig, error) {
	var err error
	if candidate.Host == "" {
		candidate.Host = "127.0.0.1"
	}
	if candidate.Port == 0 {
		candidate.Port = 3306
	}
	if candidate.Driver == "" {
		candidate.Driver = "mysql"
	}

	candidate.Host, err = prompt(input, output, "Host", candidate.Host)
	if err != nil {
		return config.DatabaseConfig{}, err
	}

	port, err := prompt(input, output, "Port", strconv.Itoa(candidate.Port))
	if err != nil {
		return config.DatabaseConfig{}, err
	}
	candidate.Port, err = strconv.Atoi(port)
	if err != nil {
		return config.DatabaseConfig{}, errors.New("database port must be a number between 1 and 65535")
	}

	candidate.User, err = prompt(input, output, "Username", candidate.User)
	if err != nil {
		return config.DatabaseConfig{}, err
	}

	newSetupOutput(output).ask("Password", "hidden, leave blank if none")
	candidate.Password, err = readSecret()
	fmt.Fprintln(output)
	if err != nil {
		return config.DatabaseConfig{}, errors.New("cannot read database password from terminal")
	}

	candidate.Databases = nil

	return candidate, nil
}

func promptScope(input *bufio.Reader, output io.Writer, visible []string) ([]string, error) {
	fmt.Fprintln(output, "Visible application databases:")
	for i, name := range visible {
		fmt.Fprintf(output, "  %d. %q\n", i+1, name)
	}

	choice, err := prompt(input, output, "Select database numbers (comma-separated; no default)", "")
	if err != nil {
		return nil, err
	}

	selected, err := selectDatabases(choice, visible)
	if err != nil {
		return nil, err
	}

	fmt.Fprintf(output, "Backup scope: %q\n", selected)
	save, err := confirm(input, output, "Save credentials locally for this scope?", false)
	if err != nil {
		return nil, err
	}
	if !save {
		return nil, errors.New("configuration canceled; no settings were changed")
	}

	return selected, nil
}

func selectDatabases(choice string, visible []string) ([]string, error) {
	var selected []string
	seen := map[int]bool{}
	for _, part := range strings.Split(choice, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 1 || n > len(visible) {
			return nil, errors.New("select at least one valid database number; no settings were changed")
		}

		if !seen[n] {
			selected = append(selected, visible[n-1])
			seen[n] = true
		}
	}

	return selected, nil
}

func init() {
	configureCmd.Flags().BoolVar(&configureKeyOnly, "key", false, "set up or acknowledge the local recovery key without changing database settings")
	configureCmd.Flags().BoolVar(&configureRestoreAccess, "restore-access", false, "enable, check, or repair dashboard restore access using the saved database connection")
	configureCmd.MarkFlagsMutuallyExclusive("key", "restore-access")
	rootCmd.AddCommand(configureCmd)
}
