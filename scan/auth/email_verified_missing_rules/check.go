// Package emailverifiedmissingrules implements AUTH-010, the rules-angle view
// of AUTH-002. It de-duplicates against the per-datastore unverified-token
// probes (e.g. firestore.email_verified_not_enforced) rather than re-testing.
package emailverifiedmissingrules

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

var Def = findings.Catalog.MustParseCheckDefYAML("auth_email_verified_missing_rules", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("Equivalent to AUTH-002: see the per-datastore unverified-token checks (firestore.email_verified_not_enforced and equivalents). Ensure rules check request.auth.token.email_verified before granting data access."), nil
}
