package firebase

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/cerberauth/harnessx/probe"
)

// StorageCanaryPrefix is the isolated object-name prefix BaaSGuard writes
// canaries under.
const StorageCanaryPrefix = "__baasguard_canary"

// StorageObject is the subset of a Storage object's metadata BaaSGuard reads.
type StorageObject struct {
	Name        string `json:"name"`
	Bucket      string `json:"bucket"`
	ContentType string `json:"contentType"`
	Size        string `json:"size"`
}

// StorageListResponse is the shape of a bucket object listing.
type StorageListResponse struct {
	Items []StorageObject `json:"items"`
}

// storageObjectBase returns ".../v0/b/{bucket}/o" for the configured bucket.
func (sc *ScanContext) storageObjectBase() string {
	return sc.storageHost() + "/v0/b/" + sc.Target.StorageBucket + "/o"
}

// StorageList lists at most one object's metadata — the minimal read that
// proves a bucket is listable without downloading user files.
func (sc *ScanContext) StorageList(ctx context.Context, idToken string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method:  http.MethodGet,
		URL:     sc.storageObjectBase(),
		IDToken: idToken,
		Query:   map[string]string{"maxResults": "1"},
	})
}

// StorageObjectMetadata fetches a single object's metadata (not its bytes).
func (sc *ScanContext) StorageObjectMetadata(ctx context.Context, object, idToken string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method:  http.MethodGet,
		URL:     sc.storageObjectBase() + "/" + url.PathEscape(object),
		IDToken: idToken,
	})
}

// StorageUpload writes a small canary object via the simple media upload. It
// returns the created object's name (for cleanup) and the response.
func (sc *ScanContext) StorageUpload(ctx context.Context, object, idToken, contentType string, body []byte) (probe.Response, string, error) {
	headers := map[string]string{}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	resp, err := sc.Do(ctx, Request{
		Method:  http.MethodPost,
		URL:     sc.storageObjectBase(),
		IDToken: idToken,
		Query:   map[string]string{"name": object, "uploadType": "media"},
		Body:    body,
		Headers: headers,
	})
	if err != nil {
		return resp, "", err
	}
	var obj StorageObject
	_ = json.Unmarshal(resp.Body, &obj)
	name := obj.Name
	if name == "" {
		name = object
	}
	return resp, name, nil
}

// StorageDelete removes a canary object.
func (sc *ScanContext) StorageDelete(ctx context.Context, object, idToken string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method:  http.MethodDelete,
		URL:     sc.storageObjectBase() + "/" + url.PathEscape(object),
		IDToken: idToken,
	})
}

// StoragePreflight sends a CORS preflight (OPTIONS) with the given Origin and
// returns the response so a check can inspect Access-Control-* headers.
func (sc *ScanContext) StoragePreflight(ctx context.Context, origin string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method: http.MethodOptions,
		URL:    sc.storageObjectBase(),
		Headers: map[string]string{
			"Origin":                         origin,
			"Access-Control-Request-Method":  http.MethodGet,
			"Access-Control-Request-Headers": "authorization",
		},
	})
}

// StorageListItems parses a listing body into its objects.
func StorageListItems(body []byte) []StorageObject {
	var list StorageListResponse
	if err := json.Unmarshal(body, &list); err != nil {
		return nil
	}
	return list.Items
}
