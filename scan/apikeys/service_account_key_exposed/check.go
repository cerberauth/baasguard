// Package serviceaccountkeyexposed implements APIK-005: a service-account key
// file served publicly from Hosting. Probes a small set of well-known paths and
// reports ONLY that such a file is served — never the key body.
package serviceaccountkeyexposed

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

var Def = findings.Catalog.MustParseCheckDefYAML("apikeys_service_account_key_exposed", checkYAML)

// wellKnownPaths are the sensitive files BaaSGuard checks for public serving.
var wellKnownPaths = []string{
	"/serviceAccountKey.json",
	"/firebase-adminsdk.json",
	"/service-account.json",
	"/.env",
	"/config.json",
	"/credentials.json",
}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessHosting()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	for _, base := range sc.Target.HostingURLs {
		for _, p := range wellKnownPaths {
			resp, err := sc.HostingGet(ctx, base, p)
			if err != nil {
				return checkbase.Errored(err), nil
			}
			if firebase.StatusOK(resp.StatusCode) && firebase.LooksServiceAccount(resp.Body) {
				return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, p,
					fmt.Sprintf("a service-account key file is publicly served at %s — rotate the key immediately and remove the file (body withheld)", p)), resp.Exchange), nil
			}
		}
	}
	return checkbase.NotVulnerable(0, "no service-account key file served at the probed paths"), nil
}
