package firebase

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/cerberauth/harnessx/probe"
)

// FirestoreDocument is the subset of a Firestore REST document BaaSGuard reads.
// Fields are kept raw: BaaSGuard inspects key names, never values.
type FirestoreDocument struct {
	Name   string                     `json:"name"`
	Fields map[string]json.RawMessage `json:"fields"`
}

// FirestoreList is the response shape of a documents list / :runQuery page.
type FirestoreListResponse struct {
	Documents []FirestoreDocument `json:"documents"`
}

// FirestoreCollectionIDs is the response shape of :listCollectionIds.
type FirestoreCollectionIDs struct {
	CollectionIDs []string `json:"collectionIds"`
}

// firestoreDocumentsBase returns ".../documents" for the (default) database.
func (sc *ScanContext) firestoreDocumentsBase() string {
	return sc.firestoreHost() + "/v1/projects/" + sc.Target.ProjectID + "/databases/(default)/documents"
}

// FirestoreGet fetches a single document at path (e.g. "users/abc").
// idToken == "" sends the request unauthenticated.
func (sc *ScanContext) FirestoreGet(ctx context.Context, path, idToken string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method:  http.MethodGet,
		URL:     sc.firestoreDocumentsBase() + "/" + path,
		IDToken: idToken,
		Query:   sc.keyQuery(),
	})
}

// FirestoreList lists one page of one item from a collection — the minimal
// read that proves a collection is listable without harvesting it.
func (sc *ScanContext) FirestoreList(ctx context.Context, collection, idToken string) (probe.Response, error) {
	q := map[string]string{"pageSize": "1"}
	if sc.Target.APIKey != "" {
		q["key"] = sc.Target.APIKey
	}
	return sc.Do(ctx, Request{
		Method:  http.MethodGet,
		URL:     sc.firestoreDocumentsBase() + "/" + collection,
		IDToken: idToken,
		Query:   q,
	})
}

// FirestoreListCollectionIds lists the root collection ids.
func (sc *ScanContext) FirestoreListCollectionIds(ctx context.Context, idToken string) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method:  http.MethodPost,
		URL:     sc.firestoreDocumentsBase() + ":listCollectionIds",
		IDToken: idToken,
		Query:   sc.keyQuery(),
		Body:    []byte(`{}`),
	})
}

// CanaryStringField builds the single-field document body BaaSGuard writes as
// a canary: {fields:{marker:{stringValue: value}}}.
func CanaryStringField(value string) []byte {
	b, _ := json.Marshal(map[string]any{
		"fields": map[string]any{
			"marker": map[string]any{"stringValue": value},
		},
	})
	return b
}

// FirestoreCreate POSTs a new document into collection and returns the created
// document name (for cleanup) alongside the response.
func (sc *ScanContext) FirestoreCreate(ctx context.Context, collection, idToken string, body []byte) (probe.Response, string, error) {
	resp, err := sc.Do(ctx, Request{
		Method:  http.MethodPost,
		URL:     sc.firestoreDocumentsBase() + "/" + collection,
		IDToken: idToken,
		Query:   sc.keyQuery(),
		Body:    body,
	})
	if err != nil {
		return resp, "", err
	}
	var doc FirestoreDocument
	_ = json.Unmarshal(resp.Body, &doc)
	return resp, doc.Name, nil
}

// FirestorePatch overwrites a document at path (used by cross-user overwrite).
func (sc *ScanContext) FirestorePatch(ctx context.Context, path, idToken string, body []byte) (probe.Response, error) {
	return sc.Do(ctx, Request{
		Method:  http.MethodPatch,
		URL:     sc.firestoreDocumentsBase() + "/" + path,
		IDToken: idToken,
		Query:   sc.keyQuery(),
		Body:    body,
	})
}

// FirestoreDelete deletes a document. docName may be a full resource name
// (projects/.../documents/foo/bar, as returned by create) or a relative path.
func (sc *ScanContext) FirestoreDelete(ctx context.Context, docName, idToken string) (probe.Response, error) {
	url := sc.firestoreHost() + "/v1/" + docName
	if !isFullResourceName(docName) {
		url = sc.firestoreDocumentsBase() + "/" + docName
	}
	return sc.Do(ctx, Request{
		Method:  http.MethodDelete,
		URL:     url,
		IDToken: idToken,
		Query:   sc.keyQuery(),
	})
}

func isFullResourceName(name string) bool {
	return len(name) > 9 && name[:9] == "projects/"
}

// DocumentFieldKeys returns the sorted field names of a Firestore document in
// resp (empty if the body is not a document).
func DocumentFieldKeys(body []byte) []string {
	var doc FirestoreDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	keys := make([]string, 0, len(doc.Fields))
	for k := range doc.Fields {
		keys = append(keys, k)
	}
	return keys
}
