// Package oauthopenredirect implements AUTH-008: an unvalidated continueUri in
// accounts:createAuthUri. Aggressive-only. Uses a benign marker host BaaSGuard
// does not need to control, and only reads whether the backend rejects it.
package oauthopenredirect

import (
	"context"
	_ "embed"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_oauth_open_redirect", checkYAML)

// offAllowlistHost is a host that is not a legitimate Firebase auth domain; a
// correctly configured project rejects a continueUri pointing at it.
const offAllowlistHost = "https://baasguard-redirect-test.example/callback"

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAggressive())))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	_, resp, err := sc.CreateAuthURI(ctx, "baasguard+"+uuid.NewString()+"@example.com", offAllowlistHost)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	code := firebase.IdentityError(resp.Body)
	if code == "UNAUTHORIZED_DOMAIN" || code == "INVALID_CONTINUE_URI" || strings.Contains(code, "DOMAIN_NOT_ALLOWLISTED") {
		return checkbase.NotVulnerable(resp.StatusCode, "off-allowlist continueUri rejected: "+code), nil
	}
	if firebase.StatusOK(resp.StatusCode) {
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, offAllowlistHost,
			"TENTATIVE: createAuthUri accepted an off-allowlist continueUri without UNAUTHORIZED_DOMAIN — verify redirect-domain allowlisting"), resp.Exchange), nil
	}
	return checkbase.NotVulnerable(resp.StatusCode, "createAuthUri did not accept the off-allowlist redirect"), nil
}
