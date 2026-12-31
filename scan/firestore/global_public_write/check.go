// Package globalpublicwrite implements FS-002: unauthenticated Firestore write.
package globalpublicwrite

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_global_public_write", checkYAML)

// CanaryCollection is the isolated collection BaaSGuard writes its canary into.
const CanaryCollection = "__baasguard_canary"

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}

	marker := uuid.NewString() + " do-not-use"
	resp, docName, err := sc.FirestoreCreate(ctx, CanaryCollection, "", firebase.CanaryStringField(marker))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "unauthenticated write rejected"), nil
	}

	// Write succeeded with no auth — record the canary and clean it up.
	idx := sc.RegisterCanary("firestore", docName)
	extra := "unauthenticated write accepted"
	if !sc.Opts.NoCleanup && docName != "" {
		if delResp, delErr := sc.FirestoreDelete(ctx, docName, ""); delErr == nil && firebase.StatusOK(delResp.StatusCode) {
			sc.MarkCanaryDeleted(idx)
			extra += "; canary cleaned up"
		} else {
			extra += "; canary cleanup FAILED — manual removal required"
		}
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.RedactRef(docName),
		fmt.Sprintf("created doc %s (%s)", firebase.RedactRef(docName), extra)), resp.Exchange), nil
}
