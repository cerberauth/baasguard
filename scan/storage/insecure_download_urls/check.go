// Package insecuredownloadurls implements STOR-008: long-lived downloadTokens
// URLs. A tokenised download URL is only discoverable black-box when the bucket
// is listable, so this derives from STOR-001 and reports the durable-access
// pattern tentatively. Otherwise it is a manual-review item.
package insecuredownloadurls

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

var Def = findings.Catalog.MustParseCheckDefYAML("storage_insecure_download_urls", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessStorageBucket()))

func run(_ context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	pr, ok := harnessx.GetData[checkbase.ProbeResult](store, publicreadwrite.Check.ID)
	if !ok || !pr.Vulnerable {
		return checkbase.Info("MANUAL REVIEW: Firebase downloadTokens URLs do not expire. Audit whether any tokenised download URL has leaked (init.json, Firestore, Remote Config) and rotate tokens on sensitive objects."), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(pr.Status, "download-tokens",
		"TENTATIVE: the bucket is publicly listable (STOR-001), so Firebase downloadTokens URLs are discoverable and grant durable, non-expiring access to those objects. Rotate tokens and lock down listing."), pr.Exchange), nil
}
