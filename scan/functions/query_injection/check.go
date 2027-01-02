// Package queryinjection implements FUNC-006: injection into query-driving
// parameters. Aggressive-only, benign markers, no data extraction — it looks
// for error leakage or a differential response versus a clean baseline.
package queryinjection

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"strings"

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_query_injection", checkYAML)

// markers are benign injection probes — enough to trip naive query building,
// not to extract data.
var markers = []string{`'`, `"`, `*`, `{"$gt":""}`}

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
	for _, d := range fns {
		base, err := sc.FunctionPostURL(ctx, d.URL, []byte(`{"q":"baasguard"}`), jsonHdr())
		if err != nil {
			return checkbase.Errored(err), nil
		}
		for _, m := range markers {
			body := []byte(fmt.Sprintf(`{"q":%q}`, m))
			resp, err := sc.FunctionPostURL(ctx, d.URL, body, jsonHdr())
			if err != nil {
				return checkbase.Errored(err), nil
			}
			if injectionSignal(base.Body, resp.Body, resp.StatusCode, base.StatusCode) {
				confidence, ok := resp.Confirm(ctx, harnessx.Confidence(Def.Confidence), func(again firebase.Response) bool {
					return injectionSignal(base.Body, again.Body, again.StatusCode, base.StatusCode)
				})
				if !ok {
					continue
				}
				return checkbase.Proven(checkbase.VulnerableAs(confidence, resp.StatusCode, d.Name,
					fmt.Sprintf("TENTATIVE: function %q changed behaviour or leaked a query error on an injection marker — review query construction for unsanitised input", d.Name)), resp.Exchange, base.Exchange), nil
			}
		}
	}
	return checkbase.NotVulnerable(0, "no differential response to injection markers"), nil
}

func jsonHdr() map[string]string { return map[string]string{"Content-Type": "application/json"} }

// injectionSignal reports a likely unsanitised-query signal: a query-ish error
// string appears, or the status changed from the clean baseline.
func injectionSignal(base, got []byte, gotStatus, baseStatus int) bool {
	low := strings.ToLower(string(got))
	for _, needle := range []string{"firestore", "query", "invalid-argument", "syntaxerror", "unexpected token", "where("} {
		if strings.Contains(low, needle) && !bytes.Contains(base, []byte(needle)) {
			return true
		}
	}
	return gotStatus >= 500 && baseStatus < 500
}
