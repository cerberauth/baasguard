// Package noreadratelimit implements RTDB-007. It reports the full-dump risk
// when RTDB-001 showed the root is readable unauthenticated — WITHOUT ever
// issuing the unscoped GET /.json that would actually dump the tree.
package noreadratelimit

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicread "github.com/cerberauth/baasguard/scan/rtdb/root_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_no_read_rate_limit", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessDatabaseURL()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	read, ok := harnessx.GetData[checkbase.ProbeResult](store, rootpublicread.Check.ID)
	if !ok || !read.Vulnerable {
		return checkbase.NotVulnerable(0, "root is not readable unauthenticated — no unscoped dump risk"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(read.Status, "/.json",
		"root is readable unauthenticated and unscoped; a single GET /.json would return the whole tree. BaaSGuard did NOT fetch it — add rules/indexing/pagination constraints."), read.Exchange), nil
}
