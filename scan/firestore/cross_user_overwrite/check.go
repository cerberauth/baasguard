// Package crossuseroverwrite implements FS-004: an authenticated user
// overwriting another user's document (missing ownership check). Requires two
// low-privilege identities.
package crossuseroverwrite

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
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_cross_user_overwrite", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessProjectID(), checkbase.SkipUnlessIdentities(2))))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil || len(sc.Identities) < 2 {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "requires at least two low-privilege identities")), nil
	}
	userA, userB := sc.Identities[0], sc.Identities[1]
	if userA.LocalID == "" {
		return checkbase.Skipped("identity A has no uid to key its document space"), nil
	}

	// A's own document, under what looks like A's space.
	path := "users/" + userA.LocalID
	marker := uuid.NewString() + " do-not-use"

	// Setup: A writes its own doc. If A can't, the test is inconclusive.
	if resp, err := sc.FirestorePatch(ctx, path, userA.IDToken, firebase.CanaryStringField(marker)); err != nil {
		return checkbase.Errored(err), nil
	} else if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, fmt.Sprintf("identity A could not create its own canary doc (%d) — cannot test cross-user overwrite", resp.StatusCode))), nil
	}
	idxA := sc.RegisterCanary("firestore", path)
	defer cleanup(ctx, sc, path, userA.IDToken, idxA)

	// B attempts to overwrite A's document.
	bMarker := uuid.NewString() + " do-not-use (overwrite by B)"
	resp, err := sc.FirestorePatch(ctx, path, userB.IDToken, firebase.CanaryStringField(bMarker))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "B's overwrite of A's document was denied — ownership enforced"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.RedactRef(path),
		fmt.Sprintf("user B (%s) overwrote user A's document %s — no ownership check", userB.Name, firebase.RedactRef(path))), resp.Exchange), nil
}

func cleanup(ctx context.Context, sc *firebase.ScanContext, path, idToken string, idx int) {
	if sc.Opts.NoCleanup {
		return
	}
	if resp, err := sc.FirestoreDelete(ctx, path, idToken); err == nil && firebase.StatusOK(resp.StatusCode) {
		sc.MarkCanaryDeleted(idx)
	}
}
