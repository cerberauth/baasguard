// Package cmd implements the BaaSGuard command-line interface.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/cerberauth/x/telemetryx"
	"github.com/getargvio/argvio-go/cobrasdk"
	"github.com/spf13/cobra"
)

// argvioAPIKey is BaaSGuard's public_ingest-scoped Argvio API key, selecting
// the "baasguard" tenant its usage analytics land in. It is not committed: the
// release build injects it with -ldflags -X from the ARGVIO_API_KEY secret,
// and a build without one reports nothing.
var argvioAPIKey string

var (
	sqaOptOut    bool
	otelShutdown func(context.Context) error
	toolVersion  string
)

var name = "baasguard"

func NewRootCmd(projectVersion, commit, date string) (cmd *cobra.Command) {
	toolVersion = projectVersion
	var rootCmd = &cobra.Command{
		Use:     name,
		Version: projectVersion + " (commit=" + commit + ", built=" + date + ")",
		Short:   "Black-box DAST scanner for Firebase backends",
		Long: `BaaSGuard probes a Firebase project's live backends (Firestore, Realtime
Database, Authentication, Cloud Storage, Cloud Functions, Remote Config,
Hosting and App Check) over HTTPS to find security misconfigurations.

Only scan projects you own or are explicitly authorised to test.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		// OpenTelemetry stays for observability (scan and check spans and
		// timings); usage analytics go to Argvio, see telemetryx.Instrument.
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if !sqaOptOut {
				otelShutdown, _ = telemetryx.New(cmd.Context(), name, projectVersion, telemetryx.WithCommit(commit), telemetryx.WithBuildDate(date))
			}
		},
		PersistentPostRun: func(cmd *cobra.Command, args []string) {
			shutdownOTel(cmd.Context())
		},
	}

	scanCmd := newScanCommand()
	// a scan exits 1 to report findings, not a failure
	cobrasdk.MarkVerdict(scanCmd, telemetryx.ExitFindings)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(newCatalogCommand())

	rootCmd.PersistentFlags().BoolVarP(&sqaOptOut, "sqa-opt-out", "", false, "Opt out of sending anonymous usage statistics and crash reports to help improve the tool")

	return rootCmd
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the RootCmd.
func Execute(projectVersion, commit, date string) {
	c := NewRootCmd(projectVersion, commit, date)
	argvioShutdown := telemetryx.Instrument(c, projectVersion, argvioAPIKey)
	defer func() {
		_ = argvioShutdown(context.Background())
		shutdownOTel(context.Background())
	}()

	if err := telemetryx.Execute(c); err != nil {
		_ = argvioShutdown(context.Background())
		shutdownOTel(context.Background())

		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errUnreachable) {
			// nolint: gocritic // false positive
			os.Exit(telemetryx.ExitFailure)
		}
		// nolint: gocritic // false positive
		os.Exit(1)
	}
}

// shutdownOTel flushes the OpenTelemetry pipeline once, if one was started.
func shutdownOTel(ctx context.Context) {
	if otelShutdown != nil {
		_ = otelShutdown(ctx)
		otelShutdown = nil
	}
}
