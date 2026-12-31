// Package globalpublicread implements FS-001: unauthenticated Firestore read.
package globalpublicread

import (
	"context"
	_ "embed"
	"encoding/json"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_global_public_read", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}

	// Try the configured collection wordlist unauthenticated first.
	open, found, err := sc.ProbeOpenRead(ctx, "", sc.Opts.CollectionWordlist())
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if found {
		extra := "collection readable unauthenticated"
		if !open.HasDocuments {
			extra = "collection readable unauthenticated (page empty; rule still permits read)"
		}
		return checkbase.Proven(checkbase.Vulnerable(open.Status, open.Collection, extra), open.Exchange), nil
	}

	// Fall back to the root collection listing.
	resp, err := sc.FirestoreListCollectionIds(ctx, "")
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if firebase.StatusOK(resp.StatusCode) {
		var ids struct {
			CollectionIDs []string `json:"collectionIds"`
		}
		_ = json.Unmarshal(resp.Body, &ids)
		if len(ids.CollectionIDs) > 0 {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, ":listCollectionIds",
				"root collection ids listable unauthenticated"), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(resp.StatusCode, "no public read detected"), nil
}
