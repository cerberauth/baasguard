// Package weakpasswordpolicy implements AUTH-004: a trivially weak password
// accepted at sign-up. Capped at three attempts; any account created is
// deleted. Gated behind --allow-account-creation.
package weakpasswordpolicy

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_weak_password_policy", checkYAML)

// weakPasswords is the tiny fixed list probed, capped at three.
var weakPasswords = []string{"123456", "password", "aaaaaa"}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAccountCreation())))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	for _, pw := range weakPasswords {
		email := "baasguard-test+" + uuid.NewString() + "@example.com"
		resp, err := sc.SignUpRaw(ctx, email, pw)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			continue // WEAK_PASSWORD or other rejection — policy held for this one
		}
		// Accepted: delete the created account.
		var parsed struct {
			IDToken string `json:"idToken"`
		}
		_ = json.Unmarshal(resp.Body, &parsed)
		if parsed.IDToken != "" {
			_ = sc.DeleteAccount(ctx, parsed.IDToken)
		}
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, pw,
			fmt.Sprintf("sign-up accepted the weak password %q — no password-strength policy", pw)), resp.Exchange), nil
	}
	return checkbase.NotVulnerable(0, "all weak passwords were rejected — a strength policy is enforced"), nil
}
