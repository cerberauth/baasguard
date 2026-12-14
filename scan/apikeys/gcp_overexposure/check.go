// Package gcpoverexposure implements APIK-004. Project-level IAM breadth is not
// observable black-box; this is a manual-review item unless another check
// demonstrated over-broad privilege in practice.
package gcpoverexposure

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

var Def = findings.Catalog.MustParseCheckDefYAML("apikeys_gcp_overexposure", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: audit GCP project IAM for over-broad roles (Owner/Editor on service accounts, allUsers/allAuthenticatedUsers bindings). Not observable black-box."), nil
}
