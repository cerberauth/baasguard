// Package prototypepollution implements FUNC-011: prototype pollution / Node
// injection. Aggressive-only. It sends a benign __proto__ marker and checks
// whether the polluted property surfaces in a later response.
package prototypepollution

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("functions_prototype_pollution", checkYAML)

// marker is a unique, benign value injected via __proto__; if it echoes back in
// a default property, the prototype was polluted.
const marker = "baasguard_pp_marker"

var payload = []byte(`{"__proto__":{"baasguardPolluted":"` + marker + `"},"constructor":{"prototype":{"baasguardPolluted":"` + marker + `"}}}`)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAggressive()))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	fns := discover.Functions(store)
	if len(fns) == 0 {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "no discovered functions to probe (see FUNC-004)")), nil
	}
	hdr := map[string]string{"Content-Type": "application/json"}
	for _, d := range fns {
		// Pollute, then make a plain request and see whether the injected
		// default property surfaces.
		if _, err := sc.FunctionPostURL(ctx, d.URL, payload, hdr); err != nil {
			return checkbase.Errored(err), nil
		}
		resp, err := sc.FunctionPostURL(ctx, d.URL, []byte(`{}`), hdr)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if strings.Contains(string(resp.Body), marker) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, d.Name,
				fmt.Sprintf("TENTATIVE: injected __proto__ property surfaced in %q's response — prototype pollution likely", d.Name)), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "no injected prototype property surfaced"), nil
}
