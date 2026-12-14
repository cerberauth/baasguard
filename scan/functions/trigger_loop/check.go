// Package triggerloop implements FUNC-009. Trigger fan-out loops are not safely
// testable black-box (they incur billing), so this is a manual-review item.
package triggerloop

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_trigger_loop", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: review write-triggered functions for fan-out that can re-trigger itself (a document write handler that writes back to a watched path). Not tested — exercising it would incur billing."), nil
}
