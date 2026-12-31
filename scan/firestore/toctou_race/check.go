// Package toctourace implements FS-010: get()-based TOCTOU. A genuine race is
// destructive and unreliable black-box, so BaaSGuard never attempts one — this
// emits a manual-review item so coverage is visible without false confidence.
package toctourace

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

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_toctou_race", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: if any rule gates access via get() of a document you can mutate, it may be racable. Not tested — exploitation is destructive and unreliable black-box. Review firestore.rules for cross-document get()/exists() gating."), nil
}
