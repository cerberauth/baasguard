// Package unrestrictedlist implements FS-012: bulk-listable Firestore
// collection. It reuses FS-001's read probe rather than issuing fresh
// requests, so BaaSGuard never paginates or harvests.
package unrestrictedlist

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_unrestricted_list", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	readResult, ok := harnessx.GetData[checkbase.ProbeResult](store, globalpublicread.Check.ID)
	if !ok || !readResult.Vulnerable {
		return checkbase.NotVulnerable(0, "no unauthenticated read detected"), nil
	}
	// A collection readable with pageSize=1 returned a documents page, so it
	// is listable. The root :listCollectionIds surrogate is not a bulk list,
	// so exclude it.
	if readResult.Payload == ":listCollectionIds" {
		return checkbase.NotVulnerable(readResult.Status, "only root collection ids were listable"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(readResult.Status, readResult.Payload,
		"collection is bulk-listable; full harvest possible (not paginated by BaaSGuard)"), readResult.Exchange), nil
}
