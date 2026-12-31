// Package appchecknotenforced implements AUTH-014: App Check not enforced on
// auth endpoints. The signal is that an Identity Toolkit REST call from a
// non-app client, carrying no X-Firebase-AppCheck token, is answered rather
// than rejected. Cross-references the App Check rollup (APPCHECK-001).
package appchecknotenforced

import (
	"context"
	_ "embed"
	"net/http"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_appcheck_not_enforced", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	// A plain createAuthUri with no App Check header. A 403 whose body cites
	// App Check means enforcement is on; any other answer means it is not.
	_, resp, err := sc.CreateAuthURI(ctx, "baasguard+"+uuid.NewString()+"@example.com", "http://localhost")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if resp.StatusCode == http.StatusForbidden && firebase.LooksAppCheckError(resp.Body) {
		return checkbase.NotVulnerable(resp.StatusCode, "App Check enforced on auth endpoints"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "no-appcheck-token",
		"Identity Toolkit answered a non-app client with no X-Firebase-AppCheck token — App Check is not enforced on auth; bots/scripts can call these endpoints (see APPCHECK-001)"), resp.Exchange), nil
}
