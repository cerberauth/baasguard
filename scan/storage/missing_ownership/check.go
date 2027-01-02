// Package missingownership implements STOR-003: user B overwriting user A's
// object (missing ownership check). Requires two identities; cleans up.
package missingownership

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

var Def = findings.Catalog.MustParseCheckDefYAML("storage_missing_ownership", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessStorageBucket(), checkbase.SkipUnlessIdentities(2))))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil || len(sc.Identities) < 2 {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "requires at least two identities")), nil
	}
	userA, userB := sc.Identities[0], sc.Identities[1]
	if userA.LocalID == "" {
		return checkbase.Skipped("identity A has no uid to key its object path"), nil
	}
	object := "users/" + userA.LocalID + "/" + firebase.StorageCanaryPrefix + ".txt"

	// A uploads its own object; if it can't, the test is inconclusive.
	if resp, _, err := sc.StorageUpload(ctx, object, userA.IDToken, "text/plain", []byte("owner-A do-not-use\n")); err != nil {
		return checkbase.Errored(err), nil
	} else if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, fmt.Sprintf("identity A could not upload its own object (%d)", resp.StatusCode))), nil
	}
	idx := sc.RegisterCanary("storage", object)
	defer func() {
		if !sc.Opts.NoCleanup {
			if dr, derr := sc.StorageDelete(ctx, object, userA.IDToken); derr == nil && firebase.StatusOK(dr.StatusCode) {
				sc.MarkCanaryDeleted(idx)
			}
		}
	}()

	// B overwrites A's object.
	resp, _, err := sc.StorageUpload(ctx, object, userB.IDToken, "text/plain", []byte("overwrite-by-B do-not-use\n"))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "B's overwrite of A's object was denied — ownership enforced"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.RedactRef(object),
		fmt.Sprintf("user B (%s) overwrote user A's object %s — no ownership check", userB.Name, firebase.RedactRef(object))), resp.Exchange), nil
}
