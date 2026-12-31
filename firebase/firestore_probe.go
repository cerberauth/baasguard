package firebase

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/cerberauth/harnessx"
)

// OpenCollection is a Firestore collection found readable/listable without the
// privilege it should require.
type OpenCollection struct {
	Collection string
	Status     int
	// HasDocuments is true when the listed page returned at least one document.
	HasDocuments bool
	// FirstDocName is the resource name of the first listed document, if any.
	FirstDocName string

	// Exchange proves it.
	Exchange *harnessx.Exchange
}

// ProbeOpenRead walks collections (stopping at the first open one) listing a
// single page with idToken ("" = unauthenticated). It returns the first
// collection that answers 2xx — i.e. readable when it should not be — or
// ok=false when every collection was denied (401/403) or absent (404).
//
// It reads at most one page of one item per collection and never paginates,
// honouring the "do not harvest" rule.
func (sc *ScanContext) ProbeOpenRead(ctx context.Context, idToken string, collections []string) (OpenCollection, bool, error) {
	for _, coll := range collections {
		resp, err := sc.FirestoreList(ctx, coll, idToken)
		if err != nil {
			return OpenCollection{}, false, err
		}
		if !StatusOK(resp.StatusCode) {
			continue // 401/403 = rules working, 404 = no such collection
		}
		var list FirestoreListResponse
		_ = json.Unmarshal(resp.Body, &list)
		open := OpenCollection{Collection: coll, Status: resp.StatusCode, HasDocuments: len(list.Documents) > 0, Exchange: resp.Exchange}
		if open.HasDocuments {
			open.FirstDocName = list.Documents[0].Name
		}
		return open, true, nil
	}
	return OpenCollection{}, false, nil
}

// SensitiveExposure is a document whose returned field names look sensitive.
type SensitiveExposure struct {
	Collection string
	DocName    string
	Keys       []string // sensitive-looking field names only

	// Exchange proves it.
	Exchange *harnessx.Exchange
}

// ProbeSensitiveFields lists one document from each collection with idToken and
// returns the first whose field names include sensitive-looking keys. Name-match
// only: values are never inspected.
func (sc *ScanContext) ProbeSensitiveFields(ctx context.Context, idToken string, collections []string) (SensitiveExposure, bool, error) {
	for _, coll := range collections {
		resp, err := sc.FirestoreList(ctx, coll, idToken)
		if err != nil {
			return SensitiveExposure{}, false, err
		}
		if !StatusOK(resp.StatusCode) {
			continue
		}
		var list FirestoreListResponse
		if err := json.Unmarshal(resp.Body, &list); err != nil || len(list.Documents) == 0 {
			continue
		}
		doc := list.Documents[0]
		keys := make([]string, 0, len(doc.Fields))
		for k := range doc.Fields {
			keys = append(keys, k)
		}
		if sensitive := SensitiveKeys(keys); len(sensitive) > 0 {
			return SensitiveExposure{Collection: coll, DocName: doc.Name, Keys: sensitive, Exchange: resp.Exchange}, true, nil
		}
	}
	return SensitiveExposure{}, false, nil
}

// RelativePath strips the "projects/.../documents/" prefix from a full
// Firestore resource name, returning the path relative to the documents root
// (e.g. "users/abc"). A name without that prefix is returned unchanged.
func RelativePath(resourceName string) string {
	const marker = "/documents/"
	if i := strings.Index(resourceName, marker); i >= 0 {
		return resourceName[i+len(marker):]
	}
	return resourceName
}
