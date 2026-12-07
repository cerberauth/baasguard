package firebase

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx/probe"
)

// RTDBCanaryPath is the isolated node BaaSGuard writes RTDB canaries under.
// BaaSGuard NEVER writes to the root "/".
const RTDBCanaryPath = "__baasguard_canary"

// rtdbURL builds "{DatabaseURL}/{path}.json" for the REST surface. An empty
// path addresses the root (".json").
func (sc *ScanContext) rtdbURL(path string) string {
	base := sc.Target.NormalizedDatabaseURL()
	path = strings.Trim(path, "/")
	if path == "" {
		return base + "/.json"
	}
	return base + "/" + path + ".json"
}

// rtdbQuery assembles the query for an RTDB REST call: the ID token as ?auth=,
// ?shallow=true, and any extra params.
func rtdbQuery(idToken string, shallow bool, extra map[string]string) map[string]string {
	q := map[string]string{}
	for k, v := range extra {
		q[k] = v
	}
	if idToken != "" {
		q["auth"] = idToken
	}
	if shallow {
		q["shallow"] = "true"
	}
	return q
}

// RTDBGet reads a node. shallow=true returns keys only (no bulk values).
func (sc *ScanContext) RTDBGet(ctx context.Context, path, idToken string, shallow bool) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method: http.MethodGet,
		URL:    sc.rtdbURL(path),
		Query:  rtdbQuery(idToken, shallow, nil),
	})
}

// RTDBOrderBy issues an orderBy query against a node (used to infer .indexOn).
func (sc *ScanContext) RTDBOrderBy(ctx context.Context, path, idToken, field string) (probe.Response, error) {
	// orderBy values must be JSON-quoted strings.
	q := rtdbQuery(idToken, false, map[string]string{
		"orderBy":      `"` + field + `"`,
		"limitToFirst": "1",
	})
	return sc.Do(ctx, Request{Method: http.MethodGet, URL: sc.rtdbURL(path), Query: q})
}

// RTDBPut writes (overwrites) a node with a JSON body.
func (sc *ScanContext) RTDBPut(ctx context.Context, path, idToken string, body []byte) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method: http.MethodPut,
		URL:    sc.rtdbURL(path),
		Query:  rtdbQuery(idToken, false, nil),
		Body:   body,
	})
}

// RTDBDelete removes a node.
func (sc *ScanContext) RTDBDelete(ctx context.Context, path, idToken string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method: http.MethodDelete,
		URL:    sc.rtdbURL(path),
		Query:  rtdbQuery(idToken, false, nil),
	})
}

// RTDBTopLevelKeys parses a shallow RTDB response body into its top-level key
// names. A shallow read returns {"key1":true,"key2":true,...}; a scalar or
// null returns no keys.
func RTDBTopLevelKeys(body []byte) []string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	return keys
}

// RTDBIsNull reports whether an RTDB body is the literal null (empty but
// readable).
func RTDBIsNull(body []byte) bool {
	return strings.TrimSpace(string(body)) == "null"
}
