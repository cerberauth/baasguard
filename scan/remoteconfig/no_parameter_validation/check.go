// Package noparametervalidation implements RC-004: Remote Config values are
// client-overridable by design. This is a client-trust issue, not an active
// probe — a manual-review item.
package noparametervalidation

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

var Def = findings.Catalog.MustParseCheckDefYAML("remoteconfig_no_parameter_validation", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: Remote Config values are client-overridable by design. Never make a security decision (feature gating for entitlements, auth bypass flags) based on an RC value alone — enforce it server-side."), nil
}
