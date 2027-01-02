// Package webconfiginjs implements APIK-003. A Firebase web config in client JS
// is expected, so this fetches the Hosting root for recon and flags only when
// the page additionally leaks something unexpected (service-account fields).
package webconfiginjs

import (
	"context"
	_ "embed"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("apikeys_web_config_in_js", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessHosting()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	for _, base := range sc.Target.HostingURLs {
		resp, err := sc.HostingGet(ctx, base, "/")
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			continue
		}
		serviceAccount := firebase.LooksServiceAccount(resp.Body)
		if serviceAccount || strings.Contains(string(resp.Body), "private_key") {
			// The bare field name also appears in ordinary client code.
			var confidence harnessx.Confidence
			if !serviceAccount {
				confidence = harnessx.ConfidenceTentative
			}
			return checkbase.Proven(checkbase.VulnerableAs(confidence, resp.StatusCode, base,
				"the client page leaks service-account-shaped fields beyond the standard public web config — remove server credentials from client code"), resp.Exchange), nil
		}
	}
	return checkbase.Info("the public firebaseConfig in client JS is expected (used for recon/auto-config); no unexpected secrets were found embedded"), nil
}
