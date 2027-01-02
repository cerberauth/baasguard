// Package rewriteauthbypass implements HOST-002: an auth-gated route served
// unauthenticated via a rewrite. firebase.json is not readable black-box, so
// this probes a few protected-looking routes and reports tentatively when they
// return 200 (a catch-all/SPA rewrite likely serves them).
package rewriteauthbypass

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("hosting_rewrite_auth_bypass", checkYAML)

// protectedRoutes are paths that typically sit behind authentication.
var protectedRoutes = []string{"/admin", "/dashboard", "/account", "/api/admin", "/internal"}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessHosting()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	base := sc.Target.HostingURLs[0]
	// A definitely-nonexistent path: if it 200s too, a catch-all rewrite is
	// serving everything, so a 200 on a protected route proves nothing.
	control, err := sc.HostingGet(ctx, base, "/baasguard-nonexistent-"+"control")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	catchAll := firebase.StatusOK(control.StatusCode)

	for _, route := range protectedRoutes {
		resp, err := sc.HostingGet(ctx, base, route)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			continue
		}
		note := fmt.Sprintf("TENTATIVE: protected-looking route %q is served 200 unauthenticated", route)
		if catchAll {
			note += " — a catch-all/SPA rewrite serves all paths, so verify server-side auth gating rather than relying on routing"
		} else {
			note += " — and a nonexistent control path was NOT served, so this route genuinely resolves; confirm it should require auth"
		}
		confidence, ok := resp.Confirm(ctx, harnessx.Confidence(Def.Confidence), func(again firebase.Response) bool { return firebase.StatusOK(again.StatusCode) })
		if !ok {
			continue
		}
		return checkbase.Proven(checkbase.VulnerableAs(confidence, resp.StatusCode, route, note), resp.Exchange, control.Exchange), nil
	}
	return checkbase.NotVulnerable(0, "no protected-looking route was served unauthenticated"), nil
}
