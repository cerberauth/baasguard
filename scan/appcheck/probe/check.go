// Package probe is the internal plumbing check of the App Check pack. It
// probes each configured backend once without an App Check token and returns
// the per-service statuses as its Result.Data, which the App Check checks read
// back through the harnessx.ResultStore with Statuses.
package probe

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("appcheck_probe", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipOffline()))

// Statuses returns the per-service App Check statuses the probe check
// recorded, read from store, and whether the probe ran.
func Statuses(store harnessx.ResultStore) ([]firebase.AppCheckStatus, bool) {
	r, ok := store.Get(Check.ID)
	if !ok || r.Skipped || r.Err != nil {
		return nil, false
	}
	return harnessx.DataAs[[]firebase.AppCheckStatus](r)
}

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	statuses := sc.ProbeAppCheck(ctx)
	if statuses == nil {
		statuses = []firebase.AppCheckStatus{}
	}
	return harnessx.DataResult(statuses), nil
}
