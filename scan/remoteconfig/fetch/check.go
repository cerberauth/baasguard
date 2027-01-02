// Package fetch is the internal plumbing check of the Remote Config pack. It
// performs one client-style firebase:fetch with no App Check token and returns
// the outcome as its Result.Data, which the Remote Config checks read back
// through the harnessx.ResultStore with Get.
package fetch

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

var Def = findings.Catalog.MustParseCheckDefYAML("remoteconfig_fetch", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

// AppInstanceID is the generic, unconditioned client instance id BaaSGuard
// fetches as — deliberately not tied to any audience/condition.
const AppInstanceID = "baasguard-test"

// Result is the outcome of the Remote Config fetch.
type Result struct {
	// Status is the HTTP status of the fetch.
	Status int
	// Accepted is true when the fetch succeeded without an App Check token.
	Accepted bool
	// Entries are the returned parameters (raw values; mask before reporting).
	Entries map[string]string
	// State is the fetch state Remote Config reported.
	State string
	// Exchange proves the fetch.
	Exchange *harnessx.Exchange
}

// Get returns the fetch result read from store, or a non-empty reason why no
// fetch is available (skipped, failed or not run).
func Get(store harnessx.ResultStore) (Result, string) {
	r, ok := store.Get(Check.ID)
	switch {
	case !ok:
		return Result{}, "Remote Config was not fetched"
	case r.Skipped:
		return Result{}, r.SkipReason
	case r.Err != nil:
		return Result{}, "Remote Config fetch failed: " + r.Err.Error()
	}
	res, ok := harnessx.DataAs[Result](r)
	if !ok {
		return Result{}, "Remote Config was not fetched"
	}
	return res, ""
}

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if sc.Target.AppID == "" {
		return checkbase.Skipped("no AppID configured for a Remote Config fetch"), nil
	}
	f, resp, err := sc.RemoteConfigFetchNoAppCheck(ctx, AppInstanceID)
	if err != nil {
		return harnessx.Result{}, err
	}
	return harnessx.DataResult(Result{
		Status:   resp.StatusCode,
		Accepted: firebase.StatusOK(resp.StatusCode),
		Entries:  f.Entries,
		State:    f.State,
		Exchange: resp.Exchange,
	}), nil
}
