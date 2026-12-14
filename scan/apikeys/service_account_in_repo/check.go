// Package serviceaccountinrepo implements APIK-002. Finding committed config
// files is secret scanning, out of DAST scope; this is a manual-review item
// pointing at SAST/secret-scanning (the live-serving variant is APIK-005).
package serviceaccountinrepo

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

var Def = findings.Catalog.MustParseCheckDefYAML("apikeys_service_account_in_repo", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: run a SAST/secret scan (e.g. gitleaks/trufflehog) over source repos for committed google-services.json, GoogleService-Info.plist and service-account keys. APIK-005 covers the case where such a file is served live from Hosting."), nil
}
