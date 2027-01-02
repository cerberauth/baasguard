// Package notenabledany implements APPCHECK-001: the rollup that App Check is
// enforced on no service. It reads the per-service results of the internal
// probe check and reports when none enforced.
package notenabledany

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
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("appcheck_not_enabled_any", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil || sc.Offline {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	statuses, _ := probe.Statuses(store)
	if len(statuses) == 0 {
		return checkbase.Skipped(skipreason.New(skipreason.MissingInput, "no service configured to test App Check enforcement")), nil
	}
	var notEnforced, enforced []string
	for _, s := range statuses {
		if s.Enforced {
			enforced = append(enforced, s.Service)
		} else {
			notEnforced = append(notEnforced, s.Service)
		}
	}
	if len(enforced) > 0 {
		// Partial enforcement is APPCHECK-003's finding, not this rollup's.
		return checkbase.NotVulnerable(0, fmt.Sprintf("App Check enforced on at least one service (%s) — see APPCHECK-003 for the inconsistency", strings.Join(enforced, ", "))), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(0, strings.Join(notEnforced, ", "),
		fmt.Sprintf("App Check is enforced on none of the tested services (%s) — non-app clients can reach all of them", strings.Join(notEnforced, ", "))), statuses[0].Exchange), nil
}
