// Package initjsonleak implements HOST-003: /__/firebase/init.json. Serving it
// is standard (a recon aid), so a plain 200 is INFO; it is a finding only when
// the served config exposes more than the standard public web config.
package initjsonleak

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("hosting_init_json_leak", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessHosting()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	for _, base := range sc.Target.HostingURLs {
		resp, err := sc.HostingGet(ctx, base, "/__/firebase/init.json")
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			continue
		}
		if firebase.LooksServiceAccount(resp.Body) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "/__/firebase/init.json",
				"init.json exposes service-account-shaped fields beyond the standard public web config"), resp.Exchange), nil
		}
		return checkbase.Info("/__/firebase/init.json is served with the standard public web config (expected; useful for recon/auto-config, no extra secrets found)"), nil
	}
	return checkbase.NotVulnerable(0, "init.json not served"), nil
}
