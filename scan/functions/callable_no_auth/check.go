// Package callablenoauth implements FUNC-002: a callable function that does not
// enforce context.auth. It invokes the callable protocol with an empty data
// payload and no Authorization, over the function-name wordlist (capped). The
// first function returning a result (not an UNAUTHENTICATED error) is the find.
package callablenoauth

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_callable_no_auth", checkYAML)

// maxProbes hard-caps callable invocations per scan.
const maxProbes = 40

// Succeeded names the function and region of the callable BaaSGuard invoked
// without auth, for FUNC-003 to reference. Empty when none succeeded.
type Succeeded struct {
	Region string
	Name   string
	Status int
}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	probes := 0
	for _, region := range sc.Target.RegionList() {
		for _, name := range sc.Opts.FunctionWordlist() {
			for _, cand := range sc.FunctionCandidates(region, name) {
				if probes >= maxProbes {
					break
				}
				probes++
				resp, cr, err := sc.CallableInvokeURL(ctx, cand.URL, "{}")
				if err != nil {
					return checkbase.Errored(err), nil
				}
				if firebase.CallableSucceeded(resp, cr) {
					return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, name,
						fmt.Sprintf("callable %q in %s (%s) returned a result with no Authorization — context.auth not enforced", name, region, cand.Gen)), resp.Exchange), nil
				}
			}
		}
	}
	return checkbase.NotVulnerable(0, "no callable function returned a result without authentication"), nil
}
