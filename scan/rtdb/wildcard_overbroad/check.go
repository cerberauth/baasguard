// Package wildcardoverbroad implements RTDB-005: reading a sibling node you do
// not own under a $-wildcarded path. Requires an identity; skipped when the
// root is already world-readable (then it proves nothing).
package wildcardoverbroad

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicread "github.com/cerberauth/baasguard/scan/rtdb/root_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_wildcard_overbroad", checkYAML)

// wildcardParents are node names that commonly hold per-user ($uid) children.
var wildcardParents = []string{"users", "profiles", "accounts"}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessDatabaseURL(), checkbase.SkipUnlessIdentities(1))))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if read, ok := harnessx.GetData[checkbase.ProbeResult](store, rootpublicread.Check.ID); ok && read.Vulnerable {
		return checkbase.Skipped("root is world-readable (RTDB-001) — wildcard scoping proves nothing"), nil
	}
	id, ok := sc.LowestPrivIdentity()
	if !ok {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "no low-privilege identity available")), nil
	}

	// A uid that is definitely not the caller's: a second identity's, else a
	// synthetic one.
	otherUID := "baasguard-" + uuid.NewString()
	for _, other := range sc.Identities {
		if other.LocalID != "" && other.LocalID != id.LocalID {
			otherUID = other.LocalID
			break
		}
	}

	parents := append([]string{}, wildcardParents...)
	parents = append(parents, sc.Opts.Wordlist...)
	for _, parent := range parents {
		path := parent + "/" + otherUID
		resp, err := sc.RTDBGet(ctx, path, id.IDToken, true)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if firebase.StatusOK(resp.StatusCode) && !firebase.RTDBIsNull(resp.Body) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, path,
				fmt.Sprintf("%s read sibling node %q it does not own — over-broad $uid wildcard", id.Name, path)), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "sibling nodes under wildcard parents were not readable — scoping enforced"), nil
}
