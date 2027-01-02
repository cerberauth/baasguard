// Package nofilesizelimit implements STOR-005: an oversized-vs-policy upload
// accepted. Aggressive-only. Uploads ONE capped 1 MB object (never unbounded,
// never a loop) and deletes it immediately.
package nofilesizelimit

import (
	"bytes"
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

var Def = findings.Catalog.MustParseCheckDefYAML("storage_no_filesize_limit", checkYAML)

// probeSize is the single capped payload size: 1 MiB, deliberately bounded so
// BaaSGuard never fills a bucket.
const probeSize = 1 << 20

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

	object := firebase.StorageCanaryPrefix + "/" + uuid.NewString() + "-1mb.bin"
	body := bytes.Repeat([]byte{0}, probeSize)
	resp, name, err := sc.StorageUpload(ctx, object, token, "application/octet-stream", body)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "1 MB upload rejected — a size limit appears enforced"), nil
	}
	if !sc.Opts.NoCleanup {
		_, _ = sc.StorageDelete(ctx, name, token)
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, "1MB",
		"a 1 MB object was accepted — no file-size limit (storage/cost DoS risk). BaaSGuard uploaded exactly one capped object and deleted it."), resp.Exchange), nil
}
