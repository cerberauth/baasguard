// Package firebase models a Firebase/GCP project under test and provides the
// shared, rate-limited REST plumbing every BaaSGuard check reuses: the probe
// HTTP client, the per-datastore REST surfaces (Firestore, Realtime Database,
// Cloud Storage, Identity Toolkit, Remote Config, Hosting), canary
// write+cleanup, identity providers, and the secret/PII masker.
//
// A *ScanContext is placed on harnessx.Target.Data; every check reads it back
// from there (see scan/checkbase.Ctx), exactly as jwtop's checks read a
// *checkbase.ProbeCtx. This keeps the checks reusable: embedding BaaSGuard's
// pack in another harnessx engine only requires building a ScanContext.
package firebase

import "strings"

// Target is a Firebase project's public configuration plus the few derived
// values BaaSGuard needs to address its backends. Everything here is
// information a web/mobile client already ships publicly — probing it is the
// point of a black-box scan.
type Target struct {
	// ProjectID is the Firebase/GCP project id, e.g. "my-app-1234".
	ProjectID string
	// APIKey is the public Firebase Web API key (the "apiKey" field of
	// firebaseConfig). Firebase's REST surfaces accept it as a ?key= query
	// parameter; a public web key is normal, so its presence is never itself
	// a finding (see APIK-001 for the real check).
	APIKey string
	// DatabaseURL is the Realtime Database URL, e.g.
	// "https://my-app.firebaseio.com" or a regional
	// "https://my-app-default-rtdb.europe-west1.firebasedatabase.app".
	DatabaseURL string
	// StorageBucket is the default Cloud Storage bucket, e.g.
	// "my-app.appspot.com".
	StorageBucket string
	// AppID is the Firebase application id (the "appId" field), used by
	// Remote Config fetches.
	AppID string
	// AuthDomain is the "authDomain" field, e.g. "my-app.firebaseapp.com".
	AuthDomain string
	// MessagingSenderID is the "messagingSenderId" field, optional.
	MessagingSenderID string
	// HostingURLs are the Firebase Hosting origins to probe, e.g.
	// "https://my-app.web.app". Used by the HOST-* and APIK-005 surrogate
	// checks.
	HostingURLs []string
	// Regions are the Cloud Functions regions to enumerate against, e.g.
	// "us-central1". Defaults to {"us-central1"} when empty.
	Regions []string
}

// DefaultRegion is used when Target.Regions is empty.
const DefaultRegion = "us-central1"

// RegionList returns Target.Regions or, when empty, the default single region.
func (t Target) RegionList() []string {
	if len(t.Regions) == 0 {
		return []string{DefaultRegion}
	}
	return t.Regions
}

// NormalizedDatabaseURL returns DatabaseURL without a trailing slash, or "" if
// unset. RTDB checks build "{url}/path.json" on top of it.
func (t Target) NormalizedDatabaseURL() string {
	return strings.TrimRight(t.DatabaseURL, "/")
}
