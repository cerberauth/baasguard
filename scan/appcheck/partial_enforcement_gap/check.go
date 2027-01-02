// Package partialenforcementgap implements APPCHECK-003: App Check enforced on
// some services but not others. It reads the per-service results of the
// internal probe check and reports the inconsistency — the genuinely DAST-detectable,
// high-value App Check finding.
package partialenforcementgap

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/appcheck/probe"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("appcheck_partial_enforcement_gap", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil || sc.Offline {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	statuses, ok := probe.Statuses(store)
	if !ok || len(statuses) < 2 {
		return checkbase.Skipped("fewer than two services probed for App Check "), nil
	}
	var enforced, notEnforced []string
	for _, s := range statuses {
		if s.Enforced {
			enforced = append(enforced, s.Service)
		} else {
			notEnforced = append(notEnforced, s.Service)
		}
	}
	if len(enforced) == 0 || len(notEnforced) == 0 {
		return checkbase.NotVulnerable(0, "App Check enforcement is consistent across tested services"), nil
	}
	var gapProof *harnessx.Exchange
	for _, s := range statuses {
		if !s.Enforced {
			gapProof = s.Exchange
			break
		}
	}
	return checkbase.Proven(checkbase.Vulnerable(0, strings.Join(notEnforced, ", "),
		fmt.Sprintf("inconsistent App Check: enforced on [%s] but absent on [%s] — close the gap on the unenforced services",
			strings.Join(enforced, ", "), strings.Join(notEnforced, ", "))), gapProof), nil
}
