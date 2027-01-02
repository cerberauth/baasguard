// Package pathtraversal implements FS-011: document-path traversal via crafted
// document ids. Aggressive-only. It compares a traversal read against a control
// read of the same target collection: a traversal that succeeds where the
// direct read is denied is the finding.
package pathtraversal

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_path_traversal", checkYAML)

// traversalPayloads are encoded attempts to escape the source collection into
// the target one via the document id segment.
func traversalPayloads(source, target string) map[string]string {
	return map[string]string{
		"dot-dot-encoded-slash": source + "/%2e%2e%2f" + target,
		"dotdot-encoded-slash":  source + "/..%2f" + target,
	}
}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessProjectID(), checkbase.SkipUnlessAggressive())))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	wl := sc.Opts.CollectionWordlist()
	if len(wl) < 2 {
		return checkbase.Skipped("need at least two candidate collections to test traversal"), nil
	}
	source, dest := wl[0], wl[1]

	// Control: a direct read of the destination collection. Only a denial
	// (so traversal would be an actual escalation) makes the test meaningful.
	control, err := sc.FirestoreList(ctx, dest, "")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if firebase.StatusOK(control.StatusCode) {
		return checkbase.Skipped(fmt.Sprintf("destination %q is directly readable (see FS-001) — traversal adds nothing", dest)), nil
	}

	for name, path := range traversalPayloads(source, dest) {
		resp, perr := sc.FirestoreGet(ctx, path, "")
		if perr != nil {
			return checkbase.Errored(perr), nil
		}
		if firebase.StatusOK(resp.StatusCode) {
			confidence, ok := resp.Confirm(ctx, "", func(again firebase.Response) bool { return firebase.StatusOK(again.StatusCode) })
			if !ok {
				continue
			}
			return checkbase.Proven(checkbase.VulnerableAs(confidence, resp.StatusCode, path,
				fmt.Sprintf("traversal payload (%s) reached %q which was directly denied (%d)", name, dest, control.StatusCode)), resp.Exchange, control.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(control.StatusCode, "traversal payloads did not bypass the denied direct read"), nil
}
