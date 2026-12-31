// Package publicreadwrite implements STOR-001: unauthenticated list or upload
// against a Cloud Storage bucket. Reads at most one object's metadata and
// cleans up any uploaded canary.
package publicreadwrite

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

var Def = findings.Catalog.MustParseCheckDefYAML("storage_public_read_write", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessStorageBucket()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}

	// Read probe: list one object unauthenticated.
	listResp, err := sc.StorageList(ctx, "")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if firebase.StatusOK(listResp.StatusCode) {
		items := firebase.StorageListItems(listResp.Body)
		return checkbase.Proven(checkbase.Vulnerable(listResp.StatusCode, "list",
			fmt.Sprintf("bucket is listable unauthenticated (%d object(s) in one-item page) — public read", len(items))), listResp.Exchange), nil
	}

	// Write probe: upload a tiny canary unauthenticated.
	object := firebase.StorageCanaryPrefix + "/" + uuid.NewString() + ".txt"
	upResp, name, err := sc.StorageUpload(ctx, object, "", "text/plain", []byte("do-not-use\n"))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(upResp.StatusCode) {
		return checkbase.NotVulnerable(upResp.StatusCode, "bucket not listable and unauthenticated upload rejected"), nil
	}
	idx := sc.RegisterCanary("storage", name)
	extra := "unauthenticated upload accepted"
	if !sc.Opts.NoCleanup {
		if dr, derr := sc.StorageDelete(ctx, name, ""); derr == nil && firebase.StatusOK(dr.StatusCode) {
			sc.MarkCanaryDeleted(idx)
			extra += "; canary cleaned up"
		} else {
			extra += "; canary cleanup FAILED — manual removal required"
		}
	}
	return checkbase.Proven(checkbase.Vulnerable(upResp.StatusCode, firebase.RedactRef(name),
		fmt.Sprintf("uploaded %s (%s) — public write", firebase.RedactRef(name), extra)), upResp.Exchange), nil
}
