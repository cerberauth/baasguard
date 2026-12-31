package firebase

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx"
)

// HostingGet fetches base + path from a Firebase Hosting origin. path may be
// absolute ("/__/firebase/init.json"); base is any entry of Target.HostingURLs.
func (sc *ScanContext) HostingGet(ctx context.Context, base, path string) (Response, error) {
	return sc.Do(ctx, Request{Method: http.MethodGet, URL: joinURL(base, path)})
}

// HostingGetWithHeaders fetches with extra request headers (e.g. an Origin for
// a CORS probe).
func (sc *ScanContext) HostingGetWithHeaders(ctx context.Context, base, path string, headers map[string]string) (Response, error) {
	return sc.Do(ctx, Request{Method: http.MethodGet, URL: joinURL(base, path), Headers: headers})
}

// joinURL joins a base origin and a path with exactly one slash.
func joinURL(base, path string) string {
	base = strings.TrimRight(base, "/")
	if path == "" {
		return base
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}

// LooksServiceAccount reports whether a body looks like a GCP service-account
// key file: type "service_account", or both a private_key and client_email.
func LooksServiceAccount(body []byte) bool {
	s := string(body)
	if strings.Contains(s, `"type"`) && strings.Contains(s, `"service_account"`) {
		return true
	}
	return strings.Contains(s, `"private_key"`) && strings.Contains(s, `"client_email"`)
}

// APIKeyRestrictionResult reports whether a key probe was blocked by a key
// restriction and the raw status/error.
type APIKeyRestrictionResult struct {
	Blocked bool
	Reason  string
	Status  int

	// Exchange proves it.
	Exchange *harnessx.Exchange
}

// ProbeAPIKeyRestriction sends a request carrying a foreign Referer header to a
// Google API using the target's web key, to see whether the key enforces an
// HTTP-referrer / service restriction. A block (API_KEY_HTTP_REFERRER_BLOCKED /
// API_KEY_SERVICE_BLOCKED) means the key is restricted.
func (sc *ScanContext) ProbeAPIKeyRestriction(ctx context.Context, referer string) (APIKeyRestrictionResult, error) {
	resp, err := sc.Do(ctx, Request{
		Method:  http.MethodPost,
		URL:     sc.identityHost() + "/v1/accounts:createAuthUri",
		Query:   sc.apiKeyQuery(),
		Body:    []byte(`{"identifier":"baasguard@example.com","continueUri":"http://localhost"}`),
		Headers: map[string]string{"Referer": referer},
	})
	if err != nil {
		return APIKeyRestrictionResult{}, err
	}
	msg := IdentityError(resp.Body)
	reason := apiKeyBlockReason(resp.Body)
	if reason == "" {
		reason = msg
	}
	return APIKeyRestrictionResult{Blocked: apiKeyBlocked(reason), Reason: reason, Status: resp.StatusCode, Exchange: resp.Exchange}, nil
}

// apiKeyBlocked reports whether reason is one of the errors Google APIs return
// for a request a key restriction rejected.
func apiKeyBlocked(reason string) bool {
	for _, r := range []string{"API_KEY_HTTP_REFERRER_BLOCKED", "API_KEY_SERVICE_BLOCKED", "API_KEY_ANDROID_APP_BLOCKED", "API_KEY_IOS_APP_BLOCKED", "API_KEY_IP_ADDRESS_BLOCKED"} {
		if strings.Contains(reason, r) {
			return true
		}
	}
	return false
}

// apiKeyBlockReason returns the google.rpc.ErrorInfo reason of a Google API
// error, where key-restriction errors carry their code; the message itself
// only says "Requests from referer ... are blocked.".
func apiKeyBlockReason(body []byte) string {
	var parsed struct {
		Error struct {
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return ""
	}
	for _, d := range parsed.Error.Details {
		if d.Reason != "" {
			return d.Reason
		}
	}
	return ""
}
