// Package selfregistrationopen implements AUTH-003: open self-registration via
// accounts:signUp. A finding when the operator marked the target --closed-signup;
// otherwise an INFO to confirm intent. The created account is deleted.
package selfregistrationopen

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

var Def = findings.Catalog.MustParseCheckDefYAML("auth_self_registration_open", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAccountCreation())))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	email, password := firebase.TestCredentials()
	id, status, err := sc.SignUp(ctx, email, password)
	if err != nil {
		return checkbase.NotVulnerable(status, "self-registration rejected: "+err.Error()), nil
	}
	defer func() { _ = sc.DeleteAccount(ctx, id.IDToken) }()

	if sc.Opts.ClosedSignup {
		return checkbase.Proven(checkbase.Vulnerable(status, "signup-open",
			"public email/password self-registration succeeded on a surface marked invite/admin-only (--closed-signup)"), id.Exchange), nil
	}
	return checkbase.Info("public email/password signup is enabled — confirm this is intended (pass --closed-signup to flag it as a finding)"), nil
}
