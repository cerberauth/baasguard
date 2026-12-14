// Package defaultbucketexposed implements STOR-010. The bucket name being
// public is expected, so this emits a finding only when STOR-001 showed the
// bucket is actually reachable/listable; otherwise no finding.
package defaultbucketexposed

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

var Def = findings.Catalog.MustParseCheckDefYAML("storage_default_bucket_exposed", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessStorageBucket()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	pr, ok := harnessx.GetData[checkbase.ProbeResult](store, publicreadwrite.Check.ID)
	if !ok || !pr.Vulnerable {
		return checkbase.NotVulnerable(0, "bucket name is public by design and the bucket is not openly reachable — no finding"), nil
	}
	return checkbase.Info("the default bucket from the client config is reachable and open (see STOR-001) — the exposed bucket name is actionable because read/write is not locked down"), nil
}
