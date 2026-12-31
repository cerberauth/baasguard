package firebase

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx"
)

// FunctionKind classifies a discovered function by how it responded.
type FunctionKind string

const (
	// FunctionOpen: answered 2xx to an unauthenticated request.
	FunctionOpen FunctionKind = "open"
	// FunctionProtected: 401/403 (exists but gated — IAM or in-function auth).
	FunctionProtected FunctionKind = "protected"
)

// Function generations BaaSGuard enumerates.
const (
	// FunctionGen1 is the classic {region}-{projectId}.cloudfunctions.net host.
	FunctionGen1 = "gen1"
	// FunctionGen2 is the Cloud Run deterministic host
	// {name}-{projectNumber}.{region}.run.app that backs 2nd-gen functions.
	FunctionGen2 = "gen2"
)

// DiscoveredFunction is one enumerated Cloud Function endpoint. URL is the
// exact endpoint that answered, so later checks probe the same host/generation
// rather than rebuilding a gen1 URL.
type DiscoveredFunction struct {
	Region string
	Name   string
	Gen    string
	URL    string
	Status int
	Kind   FunctionKind

	// Exchange proves it.
	Exchange *harnessx.Exchange
}

// FunctionCandidate is one host/generation to try for a (region, name).
type FunctionCandidate struct {
	Gen string
	URL string
}

// FunctionURL builds the gen1 HTTPS endpoint:
// https://{region}-{projectId}.cloudfunctions.net/{name}.
func (sc *ScanContext) FunctionURL(region, name string) string {
	return "https://" + region + "-" + sc.Target.ProjectID + ".cloudfunctions.net/" + name
}

// FunctionURLGen2 builds the gen2/Cloud Run deterministic endpoint:
// https://{name}-{projectNumber}.{region}.run.app. It needs the project number
// (Target.MessagingSenderID); returns "" when that is absent. The Cloud Run
// service name of a gen2 function is the lowercased function name.
func (sc *ScanContext) FunctionURLGen2(region, name string) string {
	num := sc.Target.MessagingSenderID
	if num == "" {
		return ""
	}
	return "https://" + strings.ToLower(name) + "-" + num + "." + region + ".run.app"
}

// FunctionCandidates returns the host(s) to probe for a (region, name). In test
// mode (FunctionsHost set) it returns the single override host. Otherwise it
// returns the gen1 cloudfunctions.net endpoint and, when a project number is
// known, the gen2 Cloud Run endpoint.
func (sc *ScanContext) FunctionCandidates(region, name string) []FunctionCandidate {
	if sc.FunctionsHost != "" {
		return []FunctionCandidate{{Gen: FunctionGen1, URL: sc.FunctionsHost + "/" + name}}
	}
	cands := []FunctionCandidate{{Gen: FunctionGen1, URL: sc.FunctionURL(region, name)}}
	if g2 := sc.FunctionURLGen2(region, name); g2 != "" {
		cands = append(cands, FunctionCandidate{Gen: FunctionGen2, URL: g2})
	}
	return cands
}

// FunctionGetURL sends an unauthenticated GET to an explicit function URL.
func (sc *ScanContext) FunctionGetURL(ctx context.Context, url string) (Response, error) {
	return sc.Do(ctx, Request{Method: http.MethodGet, URL: url})
}

// FunctionPostURL sends a minimal POST to an explicit function URL.
func (sc *ScanContext) FunctionPostURL(ctx context.Context, url string, body []byte, headers map[string]string) (Response, error) {
	return sc.Do(ctx, Request{Method: http.MethodPost, URL: url, Body: body, Headers: headers})
}

// CallableResult is the Firebase callable protocol response shape.
type CallableResult struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	} `json:"error"`
}

// CallableInvokeURL calls an explicit function URL using the Firebase callable
// protocol: POST application/json with {"data":...}, no Authorization and no
// X-Firebase-AppCheck header.
func (sc *ScanContext) CallableInvokeURL(ctx context.Context, url, data string) (Response, CallableResult, error) {
	resp, err := sc.Do(ctx, Request{
		Method:  http.MethodPost,
		URL:     url,
		Body:    []byte(`{"data":` + data + `}`),
		Headers: map[string]string{"Content-Type": "application/json"},
	})
	if err != nil {
		return resp, CallableResult{}, err
	}
	var cr CallableResult
	_ = json.Unmarshal(resp.Body, &cr)
	return resp, cr, nil
}

// FunctionPreflightURL sends a CORS preflight to an explicit function URL.
func (sc *ScanContext) FunctionPreflightURL(ctx context.Context, url, origin string) (Response, error) {
	return sc.Do(ctx, Request{
		Method: http.MethodOptions,
		URL:    url,
		Headers: map[string]string{
			"Origin":                        origin,
			"Access-Control-Request-Method": http.MethodPost,
		},
	})
}

// CallableSucceeded reports whether a callable response indicates an
// authenticated-less success (a result and no UNAUTHENTICATED error).
func CallableSucceeded(resp Response, cr CallableResult) bool {
	if !StatusOK(resp.StatusCode) {
		return false
	}
	if cr.Error != nil {
		return false
	}
	return len(cr.Result) > 0
}
