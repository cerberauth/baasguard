// Package httpnoauth implements FUNC-001: an HTTP (onRequest) function reachable
// unauthenticated. It reuses FUNC-004's discovery: a function classified "open"
// answered 2xx to an unauthenticated GET.
package httpnoauth

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("functions_http_no_auth", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	var open []firebase.DiscoveredFunction
	for _, d := range discover.Functions(store) {
		if d.Kind == firebase.FunctionOpen {
			open = append(open, d)
		}
	}
	if len(open) == 0 {
		return checkbase.NotVulnerable(0, "no unauthenticated-reachable HTTP function discovered"), nil
	}
	first := open[0]
	return checkbase.Proven(checkbase.Vulnerable(first.Status, first.Name,
		fmt.Sprintf("%d HTTP function(s) answered unauthenticated (e.g. %q in %s) — require auth/IAM or validate context", len(open), first.Name, first.Region)), first.Exchange), nil
}
