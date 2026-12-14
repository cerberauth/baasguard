// Package autoscalingdos implements FUNC-008. BaaSGuard never load-tests the
// target (that would be the very DoS it warns about); this is a manual-review
// item.
package autoscalingdos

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_autoscaling_dos", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: verify maxInstances / concurrency caps and per-caller rate limits on HTTP and callable functions. BaaSGuard does not send burst traffic (it would be the DoS)."), nil
}
