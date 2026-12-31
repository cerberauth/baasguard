// Package fetchnoappcheck implements RC-001: Remote Config fetch reachable with
// no App Check token. It reads the internal fetch check's result and reports
// if parameters came back.
package fetchnoappcheck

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

var Def = findings.Catalog.MustParseCheckDefYAML("remoteconfig_fetch_no_appcheck", checkYAML)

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
		return checkbase.NotVulnerable(f.Status, "Remote Config fetch rejected without App Check"), nil
	}
	if len(f.Entries) == 0 {
		return checkbase.NotVulnerable(f.Status, "fetch succeeded without App Check but returned no parameters (state="+f.State+")"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(f.Status, fmt.Sprintf("%d parameters", len(f.Entries)),
		fmt.Sprintf("Remote Config returned %d parameter(s) to a non-app client with no App Check token", len(f.Entries))), f.Exchange), nil
}
