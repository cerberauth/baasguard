// Package overprivilegedcustomtoken implements AUTH-007: a custom token that
// mints an ID token with broad claims. Runs only when the operator supplies a
// custom token. Claims are decoded (not verified) — BaaSGuard only inspects.
package overprivilegedcustomtoken

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_overprivileged_custom_token", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if sc.Opts.CustomToken == "" {
		return checkbase.Skipped(skipreason.New(skipreason.MissingInput, "no custom token supplied (pass one to test signInWithCustomToken claims)")), nil
	}
	id, resp, err := sc.SignInWithCustomToken(ctx, sc.Opts.CustomToken)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) || id.IDToken == "" {
		return checkbase.NotVulnerable(resp.StatusCode, "custom token exchange rejected"), nil
	}
	claims := firebase.DecodeIDTokenClaims(id.IDToken)
	broad := firebase.BroadClaims(claims)
	if len(broad) == 0 {
		return checkbase.NotVulnerable(resp.StatusCode, "custom-token ID token carries no broad claims"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.JoinKeys(broad),
		"custom-token flow yielded elevated claims ["+firebase.JoinKeys(broad)+"] to a low-trust caller"), resp.Exchange), nil
}
