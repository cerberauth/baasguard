package firebase

import (
	"net/http"
	"time"

	"github.com/cerberauth/harnessx/probe"
)

// Options tunes how aggressively and safely BaaSGuard probes. The zero value
// is deliberately conservative: non-aggressive, cleanup on, no account
// creation, no SMS.
type Options struct {
	// Transport, if set, sends the requests of the default probe.
	Transport http.RoundTripper
	// Wordlist supplements the built-in guesses for collection / object /
	// function names.
	Wordlist []string
	// Aggressive enables ⚠️ checks that write unusual structures, probe
	// traversal/injection payloads, or upload non-trivial files. All such
	// checks are gated behind this and carry hard caps.
	Aggressive bool
	// NoCleanup keeps the canary documents/records/objects BaaSGuard creates
	// instead of deleting them. Set it only to debug what was written.
	NoCleanup bool
	// RateLimit is the minimum delay between probe requests. Zero means no
	// explicit limiter (the probe still retries politely).
	RateLimit time.Duration
	// Probe, when set, sends every request instead of the probe
	// NewScanContext builds, letting an embedder control the transport,
	// timeout, user agent and rate limit. RateLimit is then ignored.
	Probe *probe.Probe
	// Workers caps concurrency for checks that fan out (e.g. collection
	// wordlist probing). Zero lets the check pick a small default.
	Workers int

	// ForeignToken is an ID token minted by an unrelated Firebase project,
	// used by FS-009 to test whether `auth != null` rules accept
	// cross-project tokens.
	ForeignToken string
	// ExpectedDomain, when set, marks the hosted-domain a Google Sign-In
	// restriction is expected to enforce (AUTH-011).
	ExpectedDomain string
	// ClosedSignup marks the target as invite/admin-only, turning open
	// self-registration (AUTH-003) from INFO into a finding.
	ClosedSignup bool
	// AllowAccountCreation permits checks to create (and then delete) test
	// accounts via accounts:signUp. Required by AUTH-003/004 and the
	// unverified-email checks (FS-008 / AUTH-002).
	AllowAccountCreation bool
	// AllowSMS permits a single real sendVerificationCode to an
	// operator-owned number (AUTH-009). Off by default; never loops.
	AllowSMS bool
	// CustomToken is an operator-supplied Firebase custom token for AUTH-007.
	CustomToken string
	// CollaboratorURL is an out-of-band endpoint the operator controls, used
	// by the SSRF check (FUNC-005) as the callback target. Empty disables the
	// active SSRF probe.
	CollaboratorURL string
}

// DefaultWordlist is the small built-in list of likely collection / object /
// node / function names probed when the operator supplies none.
var DefaultWordlist = []string{
	"users", "user", "messages", "chats", "config", "settings",
	"profiles", "posts", "orders", "payments", "admin", "private",
}

// DefaultFunctionNames is the built-in Cloud Function name guess list.
var DefaultFunctionNames = []string{
	"api", "app", "helloWorld", "webhook", "stripeWebhook", "sendEmail",
	"createUser", "deleteUser", "health", "graphql", "ssr", "nextServer",
}

// CollectionWordlist returns the built-in collection guesses merged with any
// operator-supplied Wordlist, de-duplicated and order-stable.
func (o Options) CollectionWordlist() []string {
	return mergeUnique(DefaultWordlist, o.Wordlist)
}

// FunctionWordlist returns the built-in function-name guesses merged with any
// operator-supplied Wordlist, de-duplicated and order-stable.
func (o Options) FunctionWordlist() []string {
	return mergeUnique(DefaultFunctionNames, o.Wordlist)
}

func mergeUnique(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range append(append([]string{}, base...), extra...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
