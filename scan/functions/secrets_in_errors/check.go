// Package secretsinerrors implements FUNC-007: secret-shaped tokens leaking in
// a function's error output. It sends a malformed body to each discovered
// function and scans the response for secrets, masking any match before it is
// reported.
package secretsinerrors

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
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("functions_secrets_in_errors", checkYAML)

// malformed is a body likely to drive an unhandled error path.
var malformed = []byte(`{"__baasguard":`)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	fns := discover.Functions(store)
	if len(fns) == 0 {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "no discovered functions to probe (see FUNC-004)")), nil
	}
	for _, d := range fns {
		resp, err := sc.FunctionPostURL(ctx, d.URL, malformed, map[string]string{"Content-Type": "application/json"})
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if firebase.LooksSecret(string(resp.Body)) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, d.Name,
				fmt.Sprintf("function %q error output contains secret-shaped data (masked): %s", d.Name, firebase.MaskSecret(snippet(resp.Body)))), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "no secret-shaped data found in function error output"), nil
}

func snippet(b []byte) string {
	const max = 200
	if len(b) > max {
		return string(b[:max])
	}
	return string(b)
}
