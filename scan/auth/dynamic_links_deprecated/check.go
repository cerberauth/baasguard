// Package dynamiclinksdeprecated implements AUTH-015. Firebase Dynamic Links is
// sunset and its presence is largely a config/source concern, so this is a
// manual-review item unless deprecated link hosts are observed in auth flows.
package dynamiclinksdeprecated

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

var Def = findings.Catalog.MustParseCheckDefYAML("auth_dynamic_links_deprecated", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: Firebase Dynamic Links is sunset. If auth email-action or redirect URLs use page.link or *.app.goo.gl, migrate off Dynamic Links before shutdown."), nil
}
