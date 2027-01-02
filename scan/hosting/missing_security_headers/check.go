// Package missingsecurityheaders implements HOST-001: absent baseline security
// headers on a Hosting response. Reports which headers are missing. A CSP that
// is present but uses wildcards is noted (part of the Dec-2025 RCE chain).
package missingsecurityheaders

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
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("hosting_missing_security_headers", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessHosting()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	base := sc.Target.HostingURLs[0]
	resp, err := sc.HostingGet(ctx, base, "/")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	var missing []string
	if resp.Header.Get("Content-Security-Policy") == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	if resp.Header.Get("X-Frame-Options") == "" && !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options/frame-ancestors")
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	if resp.Header.Get("X-Content-Type-Options") == "" {
		missing = append(missing, "X-Content-Type-Options")
	}
	if len(missing) == 0 {
		return checkbase.NotVulnerable(resp.StatusCode, "baseline security headers present"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.JoinKeys(missing),
		fmt.Sprintf("missing security header(s): %s", strings.Join(missing, ", "))), resp.Exchange), nil
}
