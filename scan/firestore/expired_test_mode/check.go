// Package expiredtestmode implements FS-003: leftover test-mode rules. This is
// a tentative, derived finding — black-box cannot read rule text, so it keys
// off FS-001/FS-002 both succeeding unauthenticated.
package expiredtestmode

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_expired_test_mode", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	read, readOK := harnessx.GetData[checkbase.ProbeResult](store, globalpublicread.Check.ID)
	write, writeOK := harnessx.GetData[checkbase.ProbeResult](store, globalpublicwrite.Check.ID)

	openRead := readOK && read.Vulnerable
	openWrite := writeOK && write.Vulnerable
	if !openRead && !openWrite {
		return checkbase.NotVulnerable(0, "no unauthenticated access; no test-mode signature"), nil
	}

	proof := read.Exchange
	if !openRead {
		proof = write.Exchange
	}

	var signal string
	switch {
	case openRead && openWrite:
		signal = "unauthenticated read AND write both succeed"
	case openWrite:
		signal = "unauthenticated write succeeds"
	default:
		signal = "unauthenticated read succeeds"
	}
	return checkbase.Proven(checkbase.Vulnerable(0, "test-mode-signature",
		"TENTATIVE: "+signal+" — consistent with leftover test-mode rules (if request.time < timestamp.date(...)). Review firestore.rules; rule text is not visible black-box."), proof), nil
}
