// Package testmoderules implements STOR-002: leftover test-mode Storage rules,
// derived from STOR-001 succeeding unauthenticated. Tentative.
package testmoderules

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	publicreadwrite "github.com/cerberauth/baasguard/scan/storage/public_read_write"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("storage_test_mode_rules", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessStorageBucket()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	pr, ok := harnessx.GetData[checkbase.ProbeResult](store, publicreadwrite.Check.ID)
	if !ok || !pr.Vulnerable {
		return checkbase.NotVulnerable(0, "no unauthenticated access; no test-mode signature"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(pr.Status, "test-mode-signature",
		"TENTATIVE: unauthenticated Storage access succeeds ("+pr.Extra+") — consistent with leftover test-mode rules (if request.time < ...). Review storage.rules; rule text is not visible black-box."), pr.Exchange), nil
}
