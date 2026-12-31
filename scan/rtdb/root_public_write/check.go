// Package rootpublicwrite implements RTDB-002: unauthenticated write. It only
// ever touches the isolated canary path, never the root.
package rootpublicwrite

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

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_root_public_write", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessDatabaseURL()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	path := firebase.RTDBCanaryPath + "/" + uuid.NewString()
	resp, err := sc.RTDBPut(ctx, path, "", []byte(`{"marker":"do-not-use"}`))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "unauthenticated write rejected"), nil
	}
	idx := sc.RegisterCanary("rtdb", path)
	extra := "unauthenticated write accepted at canary node"
	if !sc.Opts.NoCleanup {
		if dr, derr := sc.RTDBDelete(ctx, path, ""); derr == nil && firebase.StatusOK(dr.StatusCode) {
			sc.MarkCanaryDeleted(idx)
			extra += "; canary cleaned up"
		} else {
			extra += "; canary cleanup FAILED — manual removal required"
		}
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, path, fmt.Sprintf("wrote %s (%s)", path, extra)), resp.Exchange), nil
}
