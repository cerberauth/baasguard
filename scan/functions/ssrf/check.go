// Package ssrf implements FUNC-005: SSRF via a user-supplied URL parameter.
// Aggressive-only. It probes ONLY an operator-supplied out-of-band collaborator
// host (never a third party); confirmation of the callback is out-of-band, so
// the finding is tentative from BaaSGuard's side.
package ssrf

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("functions_ssrf", checkYAML)

// urlParams are common parameter names that may drive a server-side fetch.
var urlParams = []string{"url", "uri", "target", "endpoint", "callback", "image", "webhook"}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAggressive()))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if sc.Opts.CollaboratorURL == "" {
		return checkbase.Skipped(skipreason.New(skipreason.MissingInput, "no out-of-band collaborator URL configured — cannot safely test SSRF without one")), nil
	}
	fns := discover.Functions(store)
	if len(fns) == 0 {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "no discovered functions to probe (see FUNC-004)")), nil
	}
	collab := sc.Opts.CollaboratorURL
	sent := 0
	var last *harnessx.Exchange
	for _, d := range fns {
		for _, p := range urlParams {
			body := []byte(fmt.Sprintf(`{%q:%q}`, p, collab))
			resp, err := sc.FunctionPostURL(ctx, d.URL, body, map[string]string{"Content-Type": "application/json"})
			if err != nil {
				return checkbase.Errored(err), nil
			}
			last = resp.Exchange
			sent++
		}
	}
	// A real callback must be confirmed at the collaborator; BaaSGuard cannot
	// see it from here, so this is reported tentatively.
	return checkbase.Proven(checkbase.Vulnerable(0, collab,
		fmt.Sprintf("TENTATIVE: sent %d URL-parameter probes pointing at your collaborator %s across %d function(s). Check the collaborator for inbound requests to confirm SSRF.", sent, collab, len(fns))), last), nil
}
