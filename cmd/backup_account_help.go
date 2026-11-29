package cmd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/fivemanage/db-agent/internal/database"
)

func showBackupAccountHelp(view setupOutput) {
	view.section("Which database login should I use?")
	view.note("Have a backup login? Use it here. We'll check that it can back up your database.")
	view.note("Have an admin login? Use it once. We'll offer to create a backup login and won't save the admin password.")
	view.note("Don't have either? Ask whoever manages your database for a dedicated backup login for your game database.")
}

const grantModeWithNoAutoCreateUser = "IF(FIND_IN_SET('NO_AUTO_CREATE_USER', @@SESSION.sql_mode) > 0, @@SESSION.sql_mode, CONCAT_WS(',', NULLIF(@@SESSION.sql_mode, ''), 'NO_AUTO_CREATE_USER'))"

func manualAccountGrantVersion(driver, version string) (major uint64, supported bool) {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return 0, false
	}
	major, majorErr := strconv.ParseUint(parts[0], 10, 64)
	minor, minorErr := strconv.ParseUint(parts[1], 10, 64)
	patch, patchErr := strconv.ParseUint(parts[2], 10, 64)
	if majorErr != nil || minorErr != nil || patchErr != nil {
		return 0, false
	}
	switch driver {
	case "mysql":
		// Before 8.0.16 the inspector cannot verify that partial_revokes is OFF.
		return major, major == 5 && minor == 7 || major > 8 || major == 8 && (minor > 0 || patch >= 16)
	case "mariadb":
		return major, major > 10 || major == 10 && minor >= 3
	default:
		return 0, false
	}
}

func printManualAccountGrants(output io.Writer, driver, version string, statements []string) {
	view := newSetupOutput(output)
	major, supported := manualAccountGrantVersion(driver, version)
	switch {
	case !supported:
		view.note("No grant SQL is shown. Ask your DBA to verify the server engine, full version, and exact grants locally.")
	case driver == "mariadb":
		// A separate SET can be skipped or fail while a client continues. The
		// MariaDB statement wrapper protects each grant, even when run alone.
		view.note("On MariaDB, keep SET STATEMENT and FOR GRANT together. Each statement adds NO_AUTO_CREATE_USER for that grant only, preserves your other SQL modes, and fails if the account is missing.")
		for _, statement := range statements {
			fmt.Fprintf(output, "    SET STATEMENT sql_mode = %s\n      FOR %s;\n", grantModeWithNoAutoCreateUser, statement)
		}
	case major >= 8:
		for _, statement := range statements {
			fmt.Fprintf(output, "    %s;\n", statement)
		}
	default:
		view.note("The MySQL 5.7 grants below are a commented reference, not a script to run. An unguarded grant can create a passwordless account if the account is missing.")
		view.note("Ask your DBA to confirm the exact existing account and scope. Enable NO_AUTO_CREATE_USER in the same DBA session before applying grants; keep the other modes and never change global settings for this.")
		fmt.Fprintf(output, "    SET SESSION sql_mode = %s;\n", grantModeWithNoAutoCreateUser)
		fmt.Fprintln(output, "    SELECT FIND_IN_SET('NO_AUTO_CREATE_USER', @@SESSION.sql_mode) > 0 AS no_auto_create_user;")
		view.note("Stop on any error or if the check does not return 1. Recheck after reconnecting. Do not copy or run a bare grant from this reference.")
		for _, statement := range statements {
			fmt.Fprintf(output, "    -- %s;\n", statement)
		}
	}
}

func inspectBackupLogin(ctx context.Context, input *bufio.Reader, output io.Writer, candidate config.DatabaseConfig, inspect func(context.Context, config.DatabaseConfig) database.Report) (database.Report, bool, error) {
	view := newSetupOutput(output)
	rechecked := false
	for {
		if err := ctx.Err(); err != nil {
			return database.Report{}, rechecked, err
		}
		stop := view.spin("Testing the connection")
		report := inspect(ctx, candidate)
		stop()
		if err := ctx.Err(); err != nil {
			return report, rechecked, err
		}
		help := report.BackupRepair
		if help == nil {
			return report, rechecked, nil
		}

		printFailedChecks(output, report.Checks)
		view.section("Fix backup access")
		view.note("Connection: " + describeConnection(candidate))
		if help.Guidance != "" {
			view.note(help.Guidance)
		}
		if len(help.Statements) > 0 {
			view.note(fmt.Sprintf("Ask a database administrator to apply only these missing privileges on this %s %s server, after confirming that the dedicated account and databases still exist:", serverName(report.Driver), displayText(report.Version)))
			printManualAccountGrants(output, report.Driver, report.Version, help.Statements)
		}
		view.note("1  Recheck this same login after the administrator fixes access (no SQL changes)")
		view.note("2  Change login or database connection")
		view.note("3  Cancel setup")
		for {
			choice, err := prompt(input, output, "Choose", "3")
			if err != nil {
				return report, rechecked, errCancelDatabaseSetup
			}
			switch choice {
			case "1":
				rechecked = true
			case "2":
				return report, rechecked, errChangeBackupLogin
			case "3":
				return report, rechecked, errCancelDatabaseSetup
			default:
				view.warn("Select 1, 2, or 3.")
				continue
			}
			break
		}
	}
}
