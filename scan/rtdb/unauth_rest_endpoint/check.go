// Package unauthrestendpoint implements RTDB-003: a distinct finding that the
// .json REST surface answered unauthenticated (derived from RTDB-001/002).
package unauthrestendpoint

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicread "github.com/cerberauth/baasguard/scan/rtdb/root_public_read"
	rootpublicwrite "github.com/cerberauth/baasguard/scan/rtdb/root_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_unauth_rest_endpoint", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessDatabaseURL()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	read, rOK := harnessx.GetData[checkbase.ProbeResult](store, rootpublicread.Check.ID)
	write, wOK := harnessx.GetData[checkbase.ProbeResult](store, rootpublicwrite.Check.ID)

	openRead := rOK && read.Vulnerable
	openWrite := wOK && write.Vulnerable
	if !openRead && !openWrite {
		return checkbase.NotVulnerable(0, "REST .json surface required authentication"), nil
	}
	proof := read.Exchange
	if !openRead {
		proof = write.Exchange
	}
	ops := "read"
	if openRead && openWrite {
		ops = "read and write"
	} else if openWrite {
		ops = "write"
	}
	return checkbase.Proven(checkbase.Vulnerable(0, ".json",
		"the firebaseio.com/.json REST surface answered "+ops+" without a token — REST mirrors SDK access; secure both"), proof), nil
}
