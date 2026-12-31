// Package conditionalvaluesexposed implements RC-003: gated values leaking to
// an unconditioned caller. The internal fetch check fetched with a generic,
// audience-less appInstanceId, so any parameters returned reached a caller
// matching no targeting condition.
package conditionalvaluesexposed

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/remoteconfig/fetch"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("remoteconfig_conditional_values_exposed", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	if checkbase.Ctx(target) == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	f, reason := fetch.Get(store)
	if reason != "" {
		return checkbase.Skipped(reason), nil
	}
	if !f.Accepted {
		return checkbase.Skipped("Remote Config fetch was rejected"), nil
	}
	if len(f.Entries) == 0 {
		return checkbase.NotVulnerable(0, "no parameters returned to the unconditioned fetch"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(0, fmt.Sprintf("%d parameters", len(f.Entries)),
		fmt.Sprintf("%d parameter(s) were returned to a generic, audience-less fetch — any condition-gated values are reaching unconditioned clients; enforce server-side", len(f.Entries))), f.Exchange), nil
}
