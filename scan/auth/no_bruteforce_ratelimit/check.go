// Package nobruteforceratelimit implements AUTH-006: missing sign-in brute-force
// throttling. Aggressive-only. Sends at most five wrong-password attempts for an
// operator-provided account and stops at five regardless.
package nobruteforceratelimit

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_no_bruteforce_ratelimit", checkYAML)

const maxAttempts = 5

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAggressive())))

// targetEmail returns the operator-provided account email to probe, if any.
func targetEmail(sc *firebase.ScanContext) string {
	for _, id := range sc.Identities {
		if id.Email != "" {
			return id.Email
		}
	}
	return ""
}

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	email := targetEmail(sc)
	if email == "" {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "no operator-provided account email to probe")), nil
	}

	var last *harnessx.Exchange
	for i := 0; i < maxAttempts; i++ {
		resp, err := sc.SignInWithPasswordRaw(ctx, email, "wrong-"+uuid.NewString())
		if err != nil {
			return checkbase.Errored(err), nil
		}
		last = resp.Exchange
		code := firebase.IdentityError(resp.Body)
		if strings.Contains(code, "TOO_MANY_ATTEMPTS") || strings.Contains(code, "CAPTCHA") || resp.StatusCode == 429 {
			return checkbase.NotVulnerable(resp.StatusCode,
				fmt.Sprintf("throttled after %d attempt(s): %s", i+1, code)), nil
		}
	}
	return checkbase.Proven(checkbase.Vulnerable(0, email,
		fmt.Sprintf("%d wrong-password sign-ins produced no throttling/captcha — no brute-force protection", maxAttempts)), last), nil
}
