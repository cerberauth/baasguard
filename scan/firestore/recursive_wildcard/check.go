// Package recursivewildcard implements FS-006: access cascading into nested
// sub-collections, the surrogate signature of a `match /{document=**}`
// recursive-wildcard over-grant. Runs only when FS-001 found an open parent.
package recursivewildcard

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_recursive_wildcard", checkYAML)

// maxSubcollectionGuesses caps how many sub-collection names are probed under
// the parent document.
const maxSubcollectionGuesses = 4

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	read, ok := harnessx.GetData[checkbase.ProbeResult](store, globalpublicread.Check.ID)
	if !ok || !read.Vulnerable || read.Payload == ":listCollectionIds" {
		return checkbase.Skipped("no open parent collection from FS-001 to cascade from"), nil
	}
	parent := read.Payload

	// Re-list one item of the open parent to locate a concrete document path.
	resp, err := sc.FirestoreList(ctx, parent, "")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	var list firebase.FirestoreListResponse
	if jerr := json.Unmarshal(resp.Body, &list); jerr != nil || len(list.Documents) == 0 {
		return checkbase.NotVulnerable(resp.StatusCode, "open parent returned no document to descend into"), nil
	}
	docPath := firebase.RelativePath(list.Documents[0].Name)

	// Probe nested sub-collections under that document, unauthenticated.
	guesses := sc.Opts.CollectionWordlist()
	if len(guesses) > maxSubcollectionGuesses {
		guesses = guesses[:maxSubcollectionGuesses]
	}
	for _, sub := range guesses {
		nested := docPath + "/" + sub
		nResp, nErr := sc.FirestoreList(ctx, nested, "")
		if nErr != nil {
			return checkbase.Errored(nErr), nil
		}
		if firebase.StatusOK(nResp.StatusCode) {
			confidence, ok := nResp.Confirm(ctx, "", func(again firebase.Response) bool { return firebase.StatusOK(again.StatusCode) })
			if !ok {
				continue
			}
			return checkbase.Proven(checkbase.VulnerableAs(confidence, nResp.StatusCode, nested,
				fmt.Sprintf("access cascades into sub-collection %q — consistent with a recursive {document=**} wildcard", nested)), nResp.Exchange, resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "no nested sub-collection was readable beyond the parent"), nil
}
