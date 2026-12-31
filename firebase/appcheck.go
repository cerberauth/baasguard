package firebase

import (
	"context"
	"strings"

	"github.com/cerberauth/harnessx"
)

// AppCheckStatus is the App Check enforcement result for one service.
type AppCheckStatus struct {
	Service  string
	Tested   bool
	Enforced bool // the service rejected a non-app client demanding App Check
	Status   int

	// Exchange proves it.
	Exchange *harnessx.Exchange
}

// ProbeAppCheck sends one non-app (no X-Firebase-AppCheck) request to each
// configured service and reports whether that service enforces App Check. A
// service that answers an ordinary response (2xx, or an auth/permission error
// that does not mention App Check) is NOT enforcing it.
func (sc *ScanContext) ProbeAppCheck(ctx context.Context) []AppCheckStatus {
	var out []AppCheckStatus

	enforced := func(status int, body []byte) bool {
		return status == 403 && LooksAppCheckError(body)
	}

	if sc.Target.ProjectID != "" {
		if resp, err := sc.FirestoreList(ctx, "users", ""); err == nil {
			out = append(out, AppCheckStatus{Service: "Firestore", Tested: true, Enforced: enforced(resp.StatusCode, resp.Body), Status: resp.StatusCode, Exchange: resp.Exchange})
		}
	}
	if sc.Target.NormalizedDatabaseURL() != "" {
		if resp, err := sc.RTDBGet(ctx, "", "", true); err == nil {
			out = append(out, AppCheckStatus{Service: "RTDB", Tested: true, Enforced: enforced(resp.StatusCode, resp.Body), Status: resp.StatusCode, Exchange: resp.Exchange})
		}
	}
	if sc.Target.StorageBucket != "" {
		if resp, err := sc.StorageList(ctx, ""); err == nil {
			out = append(out, AppCheckStatus{Service: "Storage", Tested: true, Enforced: enforced(resp.StatusCode, resp.Body), Status: resp.StatusCode, Exchange: resp.Exchange})
		}
	}
	if sc.Target.APIKey != "" && sc.Target.AppID != "" {
		if _, resp, err := sc.RemoteConfigFetchNoAppCheck(ctx, "baasguard-appcheck"); err == nil {
			out = append(out, AppCheckStatus{Service: "RemoteConfig", Tested: true, Enforced: enforced(resp.StatusCode, resp.Body), Status: resp.StatusCode, Exchange: resp.Exchange})
		}
	}
	return out
}

// AppCheckHeader is the header a legitimate Firebase app sends to prove an App
// Check attestation. BaaSGuard deliberately never sends it — a service that
// answers without it is not enforcing App Check.
const AppCheckHeader = "X-Firebase-AppCheck"

// LooksAppCheckError reports whether a response body indicates App Check
// enforcement rejected the request (as opposed to an ordinary auth/permission
// error). Used to distinguish "App Check on" from "App Check off".
func LooksAppCheckError(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "app check") ||
		strings.Contains(s, "appcheck") ||
		strings.Contains(s, "x-firebase-appcheck")
}
