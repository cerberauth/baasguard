// Package sessionnotinvalidated implements AUTH-012. It needs a controlled
// account (operator identity with email+password). It signs in, changes the
// password via accounts:update, then checks whether the pre-change refresh
// token still mints ID tokens. It restores the original password afterward.
package sessionnotinvalidated

import (
	"context"
	_ "embed"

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

var Def = findings.Catalog.MustParseCheckDefYAML("auth_session_not_invalidated", checkYAML)

// ControlledIdentity returns the first operator identity carrying both an email
// and a password (required to re-authenticate and change the password).
func ControlledIdentity(sc *firebase.ScanContext) (firebase.Identity, bool) {
	for _, id := range sc.Identities {
		if id.Email != "" && id.Password != "" {
			return id, true
		}
	}
	return firebase.Identity{}, false
}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAggressive())))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	id, ok := ControlledIdentity(sc)
	if !ok {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "no controlled account (operator identity with email+password) to run the session-lifecycle test")), nil
	}

	signedIn, _, err := sc.SignInPassword(ctx, id.Email, id.Password)
	if err != nil || signedIn.RefreshToken == "" {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "could not sign in the controlled account: establishing a session failed")), nil
	}
	oldRefresh := signedIn.RefreshToken

	newPassword := "BaaSGuard-rotated-" + uuid.NewString()
	if resp, uerr := sc.UpdatePassword(ctx, signedIn.IDToken, newPassword); uerr != nil || !firebase.StatusOK(resp.StatusCode) {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "could not change the controlled account's password; not testing further")), nil
	}
	// Always attempt to restore the original password.
	defer restore(ctx, sc, id.Email, newPassword, id.Password)

	refreshResp, err := sc.RefreshIDToken(ctx, oldRefresh)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if firebase.StatusOK(refreshResp.StatusCode) {
		return checkbase.Proven(checkbase.Vulnerable(refreshResp.StatusCode, "stale-refresh-token",
			"a refresh token minted before the password change still exchanged for a new ID token — sessions are not invalidated on password change"), refreshResp.Exchange), nil
	}
	return checkbase.NotVulnerable(refreshResp.StatusCode, "pre-change refresh token was rejected after password change — sessions invalidated"), nil
}

func restore(ctx context.Context, sc *firebase.ScanContext, email, currentPassword, originalPassword string) {
	signedIn, _, err := sc.SignInPassword(ctx, email, currentPassword)
	if err != nil || signedIn.IDToken == "" {
		return
	}
	_, _ = sc.UpdatePassword(ctx, signedIn.IDToken, originalPassword)
}
