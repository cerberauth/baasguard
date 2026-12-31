// Package anonymousauthenabled implements AUTH-001: anonymous auth enabled and
// ungated (accounts:signUp with no credentials returns an ID token).
package anonymousauthenabled

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_anonymous_auth_enabled", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	id, status, err := sc.Anon(ctx)
	if err != nil {
		return checkbase.NotVulnerable(status, "anonymous sign-up rejected: "+err.Error()), nil
	}
	// Record the anonymous identity so later checks (data-access escalation)
	// can reuse it, and clean it up.
	if id.IDToken != "" {
		defer func() { _ = sc.DeleteAccount(ctx, id.IDToken) }()
	}
	return checkbase.Proven(checkbase.Vulnerable(status, "anonymous-idToken",
		"accounts:signUp returned an ID token with no credentials — anonymous auth is enabled; verify it cannot reach protected Firestore/RTDB/Storage"), id.Exchange), nil
}
