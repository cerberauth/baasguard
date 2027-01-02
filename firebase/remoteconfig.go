package firebase

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/cerberauth/harnessx"
)

// RemoteConfigFetch is the subset of a firebase:fetch response BaaSGuard reads.
type RemoteConfigFetch struct {
	Entries map[string]string `json:"entries"`
	State   string            `json:"state"`

	// Exchange proves it.
	Exchange *harnessx.Exchange `json:"-"`
}

// remoteConfigProject returns the identifier used in the RC fetch path: the
// messaging sender id (project number) when available, else the project id.
func (sc *ScanContext) remoteConfigProject() string {
	if sc.Target.MessagingSenderID != "" {
		return sc.Target.MessagingSenderID
	}
	return sc.Target.ProjectID
}

// RemoteConfigFetchNoAppCheck performs a client-style Remote Config fetch with
// NO X-Firebase-AppCheck token, as a non-app client would. Returns the parsed
// entries and the raw response.
func (sc *ScanContext) RemoteConfigFetchNoAppCheck(ctx context.Context, appInstanceID string) (RemoteConfigFetch, Response, error) {
	body, _ := json.Marshal(map[string]any{
		"appId":         sc.Target.AppID,
		"appInstanceId": appInstanceID,
	})
	resp, err := sc.Do(ctx, Request{
		Method: http.MethodPost,
		URL:    sc.remoteConfigHost() + "/v1/projects/" + sc.remoteConfigProject() + "/namespaces/firebase:fetch",
		Query:  sc.apiKeyQuery(),
		Body:   body,
	})
	if err != nil {
		return RemoteConfigFetch{}, resp, err
	}
	var parsed RemoteConfigFetch
	_ = json.Unmarshal(resp.Body, &parsed)
	parsed.Exchange = resp.Exchange
	return parsed, resp, nil
}
