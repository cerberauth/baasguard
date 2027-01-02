// Package predictablepathenum implements STOR-007: predictable object paths
// fetchable unauthenticated. Aggressive-only, hard-capped, metadata (not bytes).
package predictablepathenum

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("storage_predictable_path_enum", checkYAML)

// predictablePaths is the small built-in guess list.
var predictablePaths = []string{
	"profile.jpg", "avatar.png", "users/1/avatar.png", "images/logo.png",
	"uploads/1.jpg", "public/config.json",
}

// maxProbes hard-caps how many object paths are probed.
const maxProbes = 12

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAggressive()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if sc.Target.StorageBucket == "" {
		return checkbase.Skipped(skipreason.New(skipreason.MissingInput, "no Cloud Storage bucket configured")), nil
	}

	paths := append([]string{}, predictablePaths...)
	paths = append(paths, sc.Opts.Wordlist...)
	if len(paths) > maxProbes {
		paths = paths[:maxProbes]
	}
	for _, p := range paths {
		resp, err := sc.StorageObjectMetadata(ctx, p, "")
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if firebase.StatusOK(resp.StatusCode) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, p,
				fmt.Sprintf("object %q is fetchable unauthenticated at a predictable path — private files may be enumerable", p)), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "no predictable object path was unauthenticated-readable"), nil
}
