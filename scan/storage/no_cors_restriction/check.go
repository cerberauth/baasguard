// Package nocorsrestriction implements STOR-009: a permissive CORS policy on
// Storage (wildcard or reflected origin).
package nocorsrestriction

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("storage_no_cors_restriction", checkYAML)

const testOrigin = "https://baasguard-test.example"

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessStorageBucket()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	resp, err := sc.StoragePreflight(ctx, testOrigin)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	switch acao {
	case "":
		return checkbase.NotVulnerable(resp.StatusCode, "no Access-Control-Allow-Origin reflected — CORS restricted"), nil
	case "*":
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "*",
			"Storage reflects Access-Control-Allow-Origin: * — any site can read Storage responses cross-origin"), resp.Exchange), nil
	case testOrigin:
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, testOrigin,
			"Storage echoed an arbitrary Origin into Access-Control-Allow-Origin — effectively unrestricted CORS"), resp.Exchange), nil
	default:
		return checkbase.NotVulnerable(resp.StatusCode, "Access-Control-Allow-Origin is restricted to "+acao), nil
	}
}
