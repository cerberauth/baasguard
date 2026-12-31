// Package googlesigninnodomain implements AUTH-011: Google Sign-In enabled
// without a hosted-domain restriction. Tentative — black-box cannot see the
// hosted-domain config, so it keys off whether Google is an enabled provider
// and whether the operator set an expected domain.
package googlesigninnodomain

import (
	"context"
	_ "embed"
	"slices"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_google_signin_no_domain", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	res, resp, err := sc.CreateAuthURI(ctx, "baasguard+"+uuid.NewString()+"@example.com", "http://localhost")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) || !slices.Contains(res.AllProviders, "google.com") {
		return checkbase.NotVulnerable(resp.StatusCode, "Google Sign-In not detected as an enabled provider"), nil
	}
	if sc.Opts.ExpectedDomain != "" {
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "google.com",
			"TENTATIVE: Google Sign-In is enabled and a hosted-domain restriction was expected ("+sc.Opts.ExpectedDomain+") — verify non-"+sc.Opts.ExpectedDomain+" accounts are rejected"), resp.Exchange), nil
	}
	return checkbase.Info("Google Sign-In is enabled — if accounts must be limited to a hosted domain, set the hd restriction and re-scan with --expected-domain"), nil
}
