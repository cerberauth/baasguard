// Package contenttypenotvalidated implements STOR-006: a MIME-spoofed upload
// (declared image/png, payload plain text) accepted. Aggressive-only; inert
// canary, cleaned up.
package contenttypenotvalidated

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("storage_contenttype_not_validated", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAggressive()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if sc.Target.StorageBucket == "" {
		return checkbase.Skipped(skipreason.New(skipreason.MissingInput, "no Cloud Storage bucket configured")), nil
	}
	token := ""
	if id, ok := sc.LowestPrivIdentity(); ok {
		token = id.IDToken
	}

	object := firebase.StorageCanaryPrefix + "/" + uuid.NewString() + ".png"
	// Declared image/png, but the payload is plainly text.
	resp, name, err := sc.StorageUpload(ctx, object, token, "image/png", []byte("this is not a png do-not-use\n"))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "MIME-spoofed upload rejected"), nil
	}
	if !sc.Opts.NoCleanup {
		_, _ = sc.StorageDelete(ctx, name, token)
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "image/png!=text",
		"an object declaring Content-Type image/png with a text payload was accepted — no server-side content-type validation (MIME spoofing)"), resp.Exchange), nil
}
