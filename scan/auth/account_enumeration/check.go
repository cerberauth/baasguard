// Package accountenumeration implements AUTH-005: account enumeration via
// distinct error codes. It never creates accounts and never harvests — it
// probes with a single random, definitely-nonexistent identifier and reads
// whether the backend reveals that the account does not exist.
package accountenumeration

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_account_enumeration", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	randomEmail := "baasguard-nonexistent+" + uuid.NewString() + "@example.com"

	// A sign-in against a definitely-nonexistent account: EMAIL_NOT_FOUND
	// reveals non-existence; INVALID_LOGIN_CREDENTIALS (enumeration protection)
	// does not.
	resp, err := sc.SignInWithPasswordRaw(ctx, randomEmail, "wrong-"+uuid.NewString())
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if code := firebase.IdentityError(resp.Body); code == "EMAIL_NOT_FOUND" {
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, code,
			"signInWithPassword returns EMAIL_NOT_FOUND for unregistered emails (vs INVALID_PASSWORD for registered) — accounts are enumerable; enable email-enumeration protection"), resp.Exchange), nil
	}

	// Secondary: createAuthUri exposing a registered flag.
	res, authResp, err := sc.CreateAuthURI(ctx, randomEmail, "http://localhost")
	if err == nil && firebase.StatusOK(authResp.StatusCode) {
		// A healthy, enumeration-protected project does not meaningfully
		// distinguish; legacy createAuthUri echoes registered true/false.
		if len(res.AllProviders) > 0 || len(res.SigninMethods) > 0 {
			return checkbase.Proven(checkbase.VulnerableAs(harnessx.ConfidenceTentative, authResp.StatusCode, "createAuthUri",
				"accounts:createAuthUri discloses provider/registration data per identifier — usable for enumeration"), authResp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(resp.StatusCode, "auth endpoints return generic errors — enumeration protection appears enabled"), nil
}
