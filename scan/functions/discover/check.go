// Package discover is the internal plumbing check of the Cloud Functions
// pack. It walks a capped function-name wordlist across the target regions
// once, classifies each candidate by response and returns the discovered
// functions as its Result.Data, which the dependent function checks read back
// through the harnessx.ResultStore with Functions.
package discover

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

var Def = findings.Catalog.MustParseCheckDefYAML("functions_discover", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

// MaxProbes hard-caps how many function endpoints are probed per scan.
const MaxProbes = 40

// Functions returns the functions the discover check found, read from store.
// It is empty when discovery was skipped, failed or found nothing.
func Functions(store harnessx.ResultStore) []firebase.DiscoveredFunction {
	r, ok := store.Get(Check.ID)
	if !ok {
		return nil
	}
	fns, _ := harnessx.DataAs[[]firebase.DiscoveredFunction](r)
	return fns
}

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}

	discovered := []firebase.DiscoveredFunction{}
	probes := 0
	for _, region := range sc.Target.RegionList() {
		for _, name := range sc.Opts.FunctionWordlist() {
			// Probe each generation's host; record the first that exists so a
			// function deployed as gen1 or gen2 is found either way.
			for _, cand := range sc.FunctionCandidates(region, name) {
				if probes >= MaxProbes {
					break
				}
				probes++
				resp, err := sc.FunctionGetURL(ctx, cand.URL)
				if err != nil {
					return harnessx.Result{}, err
				}
				var kind firebase.FunctionKind
				switch {
				case resp.StatusCode == 404:
					continue // absent on this host
				case firebase.StatusOK(resp.StatusCode):
					kind = firebase.FunctionOpen
				case firebase.StatusDenied(resp.StatusCode):
					kind = firebase.FunctionProtected
				default:
					continue
				}
				discovered = append(discovered, firebase.DiscoveredFunction{
					Region: region, Name: name, Gen: cand.Gen, URL: cand.URL, Status: resp.StatusCode, Kind: kind, Exchange: resp.Exchange,
				})
				break // found this (region,name); don't probe its other generation
			}
		}
	}
	return harnessx.DataResult(discovered), nil
}
