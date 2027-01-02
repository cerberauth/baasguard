// Package cascadetrap implements RTDB-004: a deep child readable identically to
// its parent (no overriding child rule). Uses the lowest-privilege identity and
// reads shallow at every level.
package cascadetrap

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_cascade_trap", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessDatabaseURL(), checkbase.SkipUnlessIdentities(1))))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	id, ok := sc.LowestPrivIdentity()
	if !ok {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "no low-privilege identity available")), nil
	}
	token := id.IDToken

	// Level 0: top-level keys visible to the identity.
	path := ""
	var trail []string
	var root firebase.Response
	for depth := 0; depth < 3; depth++ {
		resp, err := sc.RTDBGet(ctx, path, token, true)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			if depth == 0 {
				return checkbase.NotVulnerable(resp.StatusCode, "identity cannot read the root — no cascade to test"), nil
			}
			return checkbase.NotVulnerable(resp.StatusCode, fmt.Sprintf("a child rule overrides the parent at depth %d — no cascade", depth)), nil
		}
		if depth == 0 {
			root = resp
		}
		keys := firebase.RTDBTopLevelKeys(resp.Body)
		if len(keys) == 0 {
			break // reached a leaf; stop descending
		}
		next := keys[0]
		if path == "" {
			path = next
		} else {
			path = path + "/" + next
		}
		trail = append(trail, next)
	}
	if len(trail) < 2 {
		return checkbase.NotVulnerable(0, "could not descend two levels — insufficient depth to prove a cascade"), nil
	}
	// the last read was of the parent of path: the child itself is the proof
	child, err := sc.RTDBGet(ctx, path, token, true)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(child.StatusCode) {
		return checkbase.NotVulnerable(child.StatusCode, "a child rule overrides the parent — no cascade"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(200, path,
		fmt.Sprintf("deep child %q readable identically to its parent as %s — no overriding child rule (cascade trap)", path, id.Name)), child.Exchange, root.Exchange), nil
}
