// Package corsmisconfig implements FUNC-012: an unsafe CORS policy on an HTTP
// function — specifically the dangerous combinations (wildcard-with-credentials
// or reflected arbitrary origin).
package corsmisconfig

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_cors_misconfig", checkYAML)

const testOrigin = "https://baasguard-test.example"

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
		resp, err := sc.FunctionPreflightURL(ctx, d.URL, testOrigin)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		acao := resp.Header.Get("Access-Control-Allow-Origin")
		acac := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
		switch {
		case acao == "*" && acac:
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, d.Name,
				fmt.Sprintf("function %q sets Access-Control-Allow-Origin: * WITH Allow-Credentials: true — unsafe credentialed wildcard CORS", d.Name)), resp.Exchange), nil
		case acao == testOrigin:
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, d.Name,
				fmt.Sprintf("function %q reflects an arbitrary Origin into Access-Control-Allow-Origin — effectively unrestricted CORS", d.Name)), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "no discovered function exposed an unsafe CORS combination"), nil
}
