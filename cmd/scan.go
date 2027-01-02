package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/reporters"
	"github.com/cerberauth/reportx"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/cerberauth/x/httpx"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/cerberauth/x/telemetryx"
	"github.com/cerberauth/x/telemetryx/scanmetrics"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"
)

var scanOtelName = "github.com/cerberauth/baasguard/cmd/scan"

type scanFlags struct {
	projectID         string
	apiKey            string
	databaseURL       string
	storageBucket     string
	appID             string
	authDomain        string
	messagingSenderID string
	hostingURLs       []string
	regions           []string

	aggressive           bool
	shortCircuit         string
	budget               int
	noCleanup            bool
	rateLimit            time.Duration
	wordlistFile         string
	allowAccountCreation bool
	allowSMS             bool
	closedSignup         bool
	foreignToken         string
	expectedDomain       string
	customToken          string
	collaboratorURL      string

	idTokens []string
	accounts []string
	useAnon  bool

	severityThreshold float64

	firestoreHost    string
	authHost         string
	secureTokenHost  string
	storageHost      string
	remoteConfigHost string
	functionsHost    string
}

func newScanCommand() *cobra.Command {
	f := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan a Firebase project for misconfigurations",
		Long: `Scan a Firebase project's live backends for security misconfigurations.

Give at least one backend identifier: the public web config values
(--project-id, --api-key, --app-id, ...), a --database-url, a
--storage-bucket or a --hosting-url. Checks whose backend is not configured
are skipped.

By default only non-intrusive probes run. Write probes use canary data under
a __baasguard_canary prefix that is deleted afterwards (unless --no-cleanup).
--aggressive enables capped injection/traversal/upload probes, and the
identity flags (--anon, --id-token, --account) enable the authenticated checks.

  baasguard scan --project-id my-app --api-key AIza... --app-id 1:123:web:abc
  baasguard scan --database-url https://my-app-default-rtdb.firebaseio.com
  baasguard scan --project-id my-app --api-key AIza... --anon --format json

Use only against projects you own or have explicit written permission to test.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runScan(cmd, f)
		},
	}

	fs := cmd.Flags()
	fs.StringVar(&f.projectID, "project-id", "", "Firebase/GCP project id")
	fs.StringVar(&f.apiKey, "api-key", "", "Firebase Web API key (public)")
	fs.StringVar(&f.databaseURL, "database-url", "", "Realtime Database URL")
	fs.StringVar(&f.storageBucket, "storage-bucket", "", "Cloud Storage bucket (e.g. my-app.appspot.com)")
	fs.StringVar(&f.appID, "app-id", "", "Firebase app id (for Remote Config)")
	fs.StringVar(&f.authDomain, "auth-domain", "", "Firebase auth domain")
	fs.StringVar(&f.messagingSenderID, "messaging-sender-id", "", "Firebase messaging sender id / project number")
	fs.StringArrayVar(&f.hostingURLs, "hosting-url", nil, "Firebase Hosting origin (repeatable)")
	fs.StringArrayVar(&f.regions, "region", nil, "Cloud Functions region (repeatable; default us-central1)")

	fs.BoolVar(&f.aggressive, "aggressive", false, "enable aggressive checks (gated, capped, may write unusual data)")
	fs.StringVar(&f.shortCircuit, "short-circuit", string(harnessx.ShortCircuitOff), "skip checks whose findings are already found: off, shadow (run everything and record what would be skipped) or on")
	fs.IntVar(&f.budget, "budget", 0, "maximum number of requests the scan may send, cheapest and most useful checks first (0 = unlimited)")
	fs.BoolVar(&f.noCleanup, "no-cleanup", false, "do not delete canary data BaaSGuard creates")
	fs.DurationVar(&f.rateLimit, "rate-limit", 0, "minimum delay between probe requests")
	fs.StringVar(&f.wordlistFile, "wordlist", "", "file of extra collection/object/function names (one per line)")
	fs.BoolVar(&f.allowAccountCreation, "allow-account-creation", false, "permit creating (and deleting) test accounts")
	fs.BoolVar(&f.allowSMS, "allow-sms", false, "permit a single SMS verification code to an operator-owned number")
	fs.BoolVar(&f.closedSignup, "closed-signup", false, "mark the target as invite/admin-only (flags open signup)")
	fs.StringVar(&f.foreignToken, "foreign-token", "", "an ID token from an unrelated project (FS-009)")
	fs.StringVar(&f.expectedDomain, "expected-domain", "", "expected Google Sign-In hosted domain (AUTH-011)")
	fs.StringVar(&f.customToken, "custom-token", "", "a Firebase custom token to test (AUTH-007)")
	fs.StringVar(&f.collaboratorURL, "collaborator-url", "", "out-of-band collaborator URL for SSRF (FUNC-005)")

	fs.StringArrayVar(&f.idTokens, "id-token", nil, "a low-privilege Firebase ID token (repeatable); format token or uid:token")
	fs.StringArrayVar(&f.accounts, "account", nil, "a controlled account as email:password (repeatable; AUTH-012/013)")
	fs.BoolVar(&f.useAnon, "anon", false, "mint an anonymous identity to probe with (needs --api-key)")

	fs.StringVar(&f.firestoreHost, "firestore-host", "", "override the Cloud Firestore REST host, e.g. an emulator (default "+firebase.DefaultFirestoreHost+")")
	fs.StringVar(&f.authHost, "auth-host", "", "override the Identity Toolkit (Firebase Auth) REST host (default "+firebase.DefaultIdentityHost+")")
	fs.StringVar(&f.secureTokenHost, "securetoken-host", "", "override the Secure Token REST host (default "+firebase.DefaultSecureTokenHost+")")
	fs.StringVar(&f.storageHost, "storage-host", "", "override the Cloud Storage for Firebase REST host (default "+firebase.DefaultStorageHost+")")
	fs.StringVar(&f.remoteConfigHost, "remoteconfig-host", "", "override the Remote Config REST host (default "+firebase.DefaultRemoteConfigHost+")")
	fs.StringVar(&f.functionsHost, "functions-host", "", "base URL serving the Cloud Functions as <base>/<name>, instead of the cloudfunctions.net and run.app hosts")

	fs.Float64Var(&f.severityThreshold, "severity-threshold", 1, "exit with code 1 when a vulnerability's CVSS score is at least this threshold")

	cobrareportx.RegisterFormatFlags(cmd)
	cobrareportx.RegisterTransportFlags(cmd)
	cobrareportx.RegisterConfidenceFlag(cmd)
	return cmd
}

func runScan(cmd *cobra.Command, f *scanFlags) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	target := firebase.Target{
		ProjectID:         f.projectID,
		APIKey:            f.apiKey,
		DatabaseURL:       f.databaseURL,
		StorageBucket:     f.storageBucket,
		AppID:             f.appID,
		AuthDomain:        f.authDomain,
		MessagingSenderID: f.messagingSenderID,
		HostingURLs:       f.hostingURLs,
		Regions:           f.regions,
	}

	wordlist, err := readWordlist(f.wordlistFile)
	if err != nil {
		return telemetryx.Reason(err, "wordlist-read-error")
	}
	opts := firebase.Options{
		Wordlist:             wordlist,
		Aggressive:           f.aggressive,
		NoCleanup:            f.noCleanup,
		RateLimit:            f.rateLimit,
		AllowAccountCreation: f.allowAccountCreation,
		AllowSMS:             f.allowSMS,
		ClosedSignup:         f.closedSignup,
		ForeignToken:         f.foreignToken,
		ExpectedDomain:       f.expectedDomain,
		CustomToken:          f.customToken,
		CollaboratorURL:      f.collaboratorURL,
	}

	reachability := &httpx.Reachability{}
	opts.Transport = reachability.Transport(nil)
	sc := firebase.NewScanContext(target, opts)
	if sc.Offline {
		return telemetryx.Reason(fmt.Errorf("no backend to scan: provide at least one of --project-id, --database-url, --storage-bucket, --api-key or --hosting-url"), "no-target")
	}
	if f.aggressive {
		telemetryx.Feature(ctx, "scan.aggressive")
	}
	if f.useAnon || len(f.idTokens) > 0 || len(f.accounts) > 0 {
		telemetryx.Feature(ctx, "scan.identities")
	}
	sc.FirestoreHost = strings.TrimRight(f.firestoreHost, "/")
	sc.IdentityHost = strings.TrimRight(f.authHost, "/")
	sc.SecureTokenHost = strings.TrimRight(f.secureTokenHost, "/")
	sc.StorageHost = strings.TrimRight(f.storageHost, "/")
	sc.RemoteConfigHost = strings.TrimRight(f.remoteConfigHost, "/")
	sc.FunctionsHost = strings.TrimRight(f.functionsHost, "/")
	sc.Identities = buildIdentities(ctx, sc, f)

	minConfidence, err := cobrareportx.MinConfidenceFromFlags(cmd)
	if err != nil {
		return err
	}

	switch harnessx.ShortCircuitMode(f.shortCircuit) {
	case harnessx.ShortCircuitOff, harnessx.ShortCircuitShadow, harnessx.ShortCircuitOn:
	default:
		return fmt.Errorf("--short-circuit must be one of: off, shadow, on")
	}

	sinks, cleanup, err := cobrareportx.SinksFromFlags(cmd)
	if err != nil {
		return err
	}
	defer cleanup()
	showAll, err := cobrareportx.ShowAllFindingsFromFlags(cmd)
	if err != nil {
		return err
	}

	reportChecks := scan.ReportChecks()
	reportxReporter := harnessreport.New(ctx, harnessreport.Config{
		ToolName:        name,
		ToolVersion:     toolVersion,
		Title:           "Firebase Security Scan",
		Sinks:           sinks,
		Checks:          reportChecks,
		ShowAllFindings: showAll,
		MinConfidence:   minConfidence,
		RedactOptions:   redactOptions(sc.Identities, f.customToken, f.foreignToken),
	})

	// OpenTelemetry keeps the scan and check spans and timings for
	// observability; the product metrics go to Argvio.
	otelReporter, _ := reporters.NewOTelReporter(
		ctx,
		otel.Tracer(scanOtelName),
		telemetryx.GetMeterProvider().Meter(scanOtelName),
		reporters.WithPrefix("firebase.scan"),
	)
	metricsReporter := scanmetrics.New(ctx, scanmetrics.Config{Checks: reportChecks})

	engine, err := scan.NewEngine(harnessx.WithReporters(otelReporter, reportxReporter, metricsReporter))
	if err != nil {
		return err
	}
	summary, err := engine.Run(ctx, harnessx.Target{URL: targetURL(target), Data: sc},
		harnessx.WithShortCircuit(harnessx.ShortCircuitMode(f.shortCircuit)),
		harnessx.WithBudget(f.budget),
	)
	if err != nil {
		return telemetryx.Reason(fmt.Errorf("scanning: %w", err), "scan-error")
	}
	for _, r := range summary.Results {
		if r.Err != nil {
			cobrareportx.WriteStatus(cmd, fmt.Sprintf("[!] %s: %v\n", r.CheckID, r.Err))
		}
	}
	if err := reportxReporter.Err(); err != nil {
		return fmt.Errorf("reporting: %w", err)
	}

	if n, highest := findingsAtThreshold(summary, reportChecks, f.severityThreshold, minConfidence); n > 0 {
		cobrareportx.WriteStatus(cmd, fmt.Sprintf("[!] %d vulnerabilit%s at or above the severity threshold %.1f (highest CVSS %.1f)\n", n, plural(n, "y", "ies"), f.severityThreshold, highest))
		cleanup()
		telemetryx.Exit(cmd, 1)
	}
	// without any answer, finding nothing says nothing about the target
	if reachability.Unreachable() {
		return telemetryx.Classified(errUnreachable, argvio.ErrorCategoryNetwork, "unreachable")
	}
	return nil
}

var errUnreachable = errors.New("no backend could be reached: every request failed")

// buildIdentities resolves the operator-supplied credentials (and optional
// anonymous sign-up) into firebase.Identity values.
func buildIdentities(ctx context.Context, sc *firebase.ScanContext, f *scanFlags) []firebase.Identity {
	var ids []firebase.Identity
	for i, tok := range f.idTokens {
		id := firebase.Identity{Name: fmt.Sprintf("user%d", i+1)}
		if uid, t, ok := strings.Cut(tok, ":"); ok {
			id.LocalID, id.IDToken = uid, t
		} else {
			id.IDToken = tok
		}
		ids = append(ids, id)
	}
	for i, acct := range f.accounts {
		email, pw, ok := strings.Cut(acct, ":")
		if !ok {
			fmt.Fprintf(os.Stderr, "warning: --account %q is not email:password, skipping\n", acct)
			continue
		}
		ids = append(ids, firebase.Identity{Name: fmt.Sprintf("account%d", i+1), Email: email, Password: pw})
	}
	if f.useAnon {
		if anon, _, err := sc.Anon(ctx); err == nil {
			ids = append(ids, anon)
		} else {
			fmt.Fprintf(os.Stderr, "warning: --anon requested but anonymous sign-up failed: %v\n", err)
		}
	}
	return ids
}

func readWordlist(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading wordlist: %w", err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if s := strings.TrimSpace(line); s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
	}
	return out, nil
}

// targetURL returns a human-facing label for the scan target.
func targetURL(t firebase.Target) string {
	switch {
	case t.ProjectID != "":
		return "firebase:" + t.ProjectID
	case t.DatabaseURL != "":
		return t.DatabaseURL
	case len(t.HostingURLs) > 0:
		return t.HostingURLs[0]
	case t.StorageBucket != "":
		return "gs://" + t.StorageBucket
	default:
		return "firebase"
	}
}

// findingsAtThreshold counts the findings found whose CVSS score is at
// least threshold with at least the confidence minConfidence, and returns the
// highest such score. Informational findings (score 0) never count.
func findingsAtThreshold(summary harnessx.ScanSummary, checks []harnessx.Check, threshold float64, minConfidence reportx.Confidence) (int, float64) {
	type observed struct {
		check    harnessx.CheckID
		resource string
		finding  harnessx.FindingID
	}
	certain := map[observed]bool{}
	for _, o := range cobrareportx.FailingObservations(summary.Observations, minConfidence) {
		certain[observed{o.CheckID, o.ResourceID, o.FindingID}] = true
	}
	scores := map[harnessx.FindingID]float64{}
	for _, c := range checks {
		for _, f := range c.Findings {
			scores[f.ID] = f.CVSSScore
		}
	}
	n, highest := 0, 0.0
	for _, r := range summary.Results {
		for _, fr := range r.Findings {
			score := scores[fr.FindingID]
			if fr.Status != harnessx.FindingFound || score <= 0 || score < threshold || !certain[observed{r.CheckID, r.ResourceID, fr.FindingID}] {
				continue
			}
			n++
			if score > highest {
				highest = score
			}
		}
	}
	return n, highest
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
