// Package adminsdkbroad implements FUNC-010. Whether a function runs with an
// over-broad service account is an IAM/source concern; black-box this is a
// manual-review item unless another check demonstrated cross-tenant access.
package adminsdkbroad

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_admin_sdk_broad", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: confirm functions use least-privilege service accounts, not the default over-broad one. If FUNC-001/002 plus a cross-data probe showed a function acting across tenants, treat that as a demonstrated privilege issue."), nil
}
