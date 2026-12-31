// Package shallowenumeration implements RTDB-008: structure disclosure via a
// shallow unauthenticated read that returns top-level key names.
package shallowenumeration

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

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_shallow_enumeration", checkYAML)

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
		return checkbase.NotVulnerable(resp.StatusCode, "shallow read denied"), nil
	}
	keys := firebase.RTDBTopLevelKeys(resp.Body)
	if len(keys) == 0 {
		return checkbase.NotVulnerable(resp.StatusCode, "shallow read returned no key names (empty or scalar)"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.JoinKeys(keys),
		fmt.Sprintf("%d top-level key name(s) disclosed to an unauthenticated shallow read", len(keys))), resp.Exchange), nil
}
