// Package debugtokeninprod implements APPCHECK-002. A debug token left in prod
// is not observable black-box; this is a manual-review item.
package debugtokeninprod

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

var Def = findings.Catalog.MustParseCheckDefYAML("appcheck_debug_token_in_prod", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: confirm App Check debug providers/tokens are disabled in production builds (FIREBASE_APPCHECK_DEBUG_TOKEN, self.FIREBASE_APPCHECK_DEBUG_TOKEN). Not observable black-box."), nil
}
