// Package refreshnotrevoked implements AUTH-013. It reuses AUTH-012's single
// password-change cycle (never changing a real account's password twice): if
// the pre-change refresh token survived, refresh tokens are not revoked.
package refreshnotrevoked

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	sessionnotinvalidated "github.com/cerberauth/baasguard/scan/auth/session_not_invalidated"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_refresh_not_revoked", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	res, ok := store.Get(sessionnotinvalidated.Check.ID)
	if !ok || res.Skipped {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "session-lifecycle test (AUTH-012) did not run")), nil
	}
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](res)
	if !ok {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "AUTH-012 produced no result to derive from")), nil
	}
	if !pr.Vulnerable {
		return checkbase.NotVulnerable(pr.Status, "refresh token was revoked on credential change (see AUTH-012)"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(pr.Status, "stale-refresh-token",
		"the pre-change refresh token still worked at the Secure Token service — refresh tokens are not revoked on credential change/logout"), pr.Exchange), nil
}
