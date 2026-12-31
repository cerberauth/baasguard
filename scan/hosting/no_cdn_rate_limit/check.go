// Package nocdnratelimit implements HOST-004. BaaSGuard never stress-tests the
// CDN; this is a manual-review item.
package nocdnratelimit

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

var Def = findings.Catalog.MustParseCheckDefYAML("hosting_no_cdn_rate_limit", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: verify CDN/WAF rate limiting and DDoS protections in front of Hosting. BaaSGuard does not send flood traffic."), nil
}
