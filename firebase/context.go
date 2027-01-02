package firebase

import (
	"sync"

	"github.com/cerberauth/harnessx/probe"
	"golang.org/x/time/rate"
)

// Default REST hosts. They are fields on ScanContext so tests can point them
// at an httptest.Server; production code leaves them at these values.
const (
	DefaultFirestoreHost    = "https://firestore.googleapis.com"
	DefaultStorageHost      = "https://firebasestorage.googleapis.com"
	DefaultIdentityHost     = "https://identitytoolkit.googleapis.com"
	DefaultSecureTokenHost  = "https://securetoken.googleapis.com"
	DefaultRemoteConfigHost = "https://firebaseremoteconfig.googleapis.com"
)

// ScanContext is the shared state every BaaSGuard check reads from
// harnessx.Target.Data. Build one with NewScanContext, or by hand in tests.
//
// It is safe for concurrent use: the probe client is concurrency-safe and the
// canary registry is mutex-guarded.
type ScanContext struct {
	Target Target
	Opts   Options
	Probe  *probe.Probe

	// Offline is set when there is no live backend to probe (URL == ""); live
	// checks skip and only the static/informational ones run.
	Offline bool

	// Identities are low-privilege credential sets for the 🔑 checks. Index 0
	// is the lowest-privilege identity available (often an anonymous user).
	// Checks needing two distinct identities (cross-user overwrite) require
	// len(Identities) >= 2.
	Identities []Identity

	// Host overrides. Empty means the corresponding Default*Host.
	FirestoreHost    string
	StorageHost      string
	IdentityHost     string
	SecureTokenHost  string
	RemoteConfigHost string
	// FunctionsHost overrides the cloudfunctions.net host pattern in tests;
	// empty uses the real {region}-{projectId}.cloudfunctions.net form.
	FunctionsHost string

	mu     sync.Mutex
	canary []CanaryRef
}

// CanaryRef records something BaaSGuard created so Cleanup can remove it and a
// report can show what was touched (redacted).
type CanaryRef struct {
	// Kind is "firestore" | "rtdb" | "storage" | "account".
	Kind string
	// Ref is the resource reference to delete (document path, RTDB path,
	// object name, or account idToken). Redact before reporting.
	Ref string
	// Deleted is set once cleanup succeeds.
	Deleted bool
}

// NewScanContext builds the pack context every BaaSGuard check reads from
// harnessx.Target.Data: opts.Probe (or a probe rate-limited by
// opts.RateLimit), and offline inferred from a target naming no backend.
func NewScanContext(target Target, opts Options) *ScanContext {
	p := opts.Probe
	if p == nil {
		var probeOpts []probe.Option
		if opts.RateLimit > 0 {
			probeOpts = append(probeOpts, probe.WithRateLimiter(rate.NewLimiter(rate.Every(opts.RateLimit), 1)))
		}
		if opts.Transport != nil {
			probeOpts = append(probeOpts, probe.WithTransport(opts.Transport))
		}
		p = probe.New(probeOpts...)
	}
	return &ScanContext{
		Target:  target,
		Opts:    opts,
		Probe:   p,
		Offline: isOffline(target),
	}
}

// isOffline reports whether target names no live backend to probe at all. A
// scan is offline only when every backend identifier is absent.
func isOffline(t Target) bool {
	return t.ProjectID == "" &&
		t.DatabaseURL == "" &&
		t.StorageBucket == "" &&
		t.APIKey == "" &&
		len(t.HostingURLs) == 0
}

func (sc *ScanContext) firestoreHost() string {
	return orDefault(sc.FirestoreHost, DefaultFirestoreHost)
}

func (sc *ScanContext) storageHost() string {
	return orDefault(sc.StorageHost, DefaultStorageHost)
}

func (sc *ScanContext) identityHost() string {
	return orDefault(sc.IdentityHost, DefaultIdentityHost)
}

func (sc *ScanContext) secureTokenHost() string {
	return orDefault(sc.SecureTokenHost, DefaultSecureTokenHost)
}

func (sc *ScanContext) remoteConfigHost() string {
	return orDefault(sc.RemoteConfigHost, DefaultRemoteConfigHost)
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// LowestPrivIdentity returns the first configured identity and whether one
// exists.
func (sc *ScanContext) LowestPrivIdentity() (Identity, bool) {
	if len(sc.Identities) == 0 {
		return Identity{}, false
	}
	return sc.Identities[0], true
}

// RegisterCanary records a created resource for cleanup/reporting and returns
// its index.
func (sc *ScanContext) RegisterCanary(kind, ref string) int {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.canary = append(sc.canary, CanaryRef{Kind: kind, Ref: ref})
	return len(sc.canary) - 1
}

// MarkCanaryDeleted flags the canary at index i as cleaned up.
func (sc *ScanContext) MarkCanaryDeleted(i int) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if i >= 0 && i < len(sc.canary) {
		sc.canary[i].Deleted = true
	}
}

// Canaries returns a copy of the recorded canary references.
func (sc *ScanContext) Canaries() []CanaryRef {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := make([]CanaryRef, len(sc.canary))
	copy(out, sc.canary)
	return out
}
