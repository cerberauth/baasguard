// Package rootpublicread implements RTDB-001: unauthenticated read of the
// Realtime Database root. It reads shallow (keys only) to avoid pulling the
// tree.
package rootpublicread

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

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_root_public_read", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessDatabaseURL()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	resp, err := sc.RTDBGet(ctx, "", "", true)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "root read denied (rules enforced)"), nil
	}
	keys := firebase.RTDBTopLevelKeys(resp.Body)
	extra := fmt.Sprintf("root readable unauthenticated; %d top-level key(s) visible (shallow)", len(keys))
	if firebase.RTDBIsNull(resp.Body) {
		extra = "root readable unauthenticated but empty (null) — rule still permits read"
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "/", extra), resp.Exchange), nil
}
