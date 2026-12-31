// Package callablenoappcheck implements FUNC-003. FUNC-002 invokes callables
// with neither Authorization nor X-Firebase-AppCheck, so a callable that
// succeeded there also demonstrates App Check is not enforced. Derived to avoid
// a duplicate invocation.
package callablenoappcheck

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	callablenoauth "github.com/cerberauth/baasguard/scan/functions/callable_no_auth"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("functions_callable_no_appcheck", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	pr, ok := harnessx.GetData[checkbase.ProbeResult](store, callablenoauth.Check.ID)
	if !ok || !pr.Vulnerable {
		return checkbase.NotVulnerable(0, "no callable succeeded without auth/App Check (see FUNC-002)"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(pr.Status, pr.Payload,
		"callable "+pr.Payload+" succeeded with no X-Firebase-AppCheck token — App Check is not enforced; bots/scripts can invoke it"), pr.Exchange), nil
}
