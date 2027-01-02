// Package nofiletypevalidation implements STOR-004: a dangerous-extension
// upload accepted. Aggressive-only; the payload is inert, under 1 KB, written
// to an isolated canary path and deleted. BaaSGuard never uploads anything
// executable that could be served and run.
package nofiletypevalidation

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
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("storage_no_filetype_validation", checkYAML)

// dangerousCanaries are inert payloads with risky extensions. Nothing here is
// executable or scriptable in a way that would run if served.
var dangerousCanaries = []struct {
	ext         string
	contentType string
	body        []byte
}{
	{".html", "text/html", []byte("<!-- baasguard canary do-not-use -->")},
	{".svg", "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><!-- do-not-use --></svg>`)},
}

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

	for _, c := range dangerousCanaries {
		object := firebase.StorageCanaryPrefix + "/" + uuid.NewString() + c.ext
		resp, name, err := sc.StorageUpload(ctx, object, token, c.contentType, c.body)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			continue
		}
		if !sc.Opts.NoCleanup {
			_, _ = sc.StorageDelete(ctx, name, token)
		}
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, c.ext,
			fmt.Sprintf("a %s object was accepted — no file-type validation", c.ext)), resp.Exchange), nil
	}
	return checkbase.NotVulnerable(0, "dangerous-extension uploads were rejected"), nil
}
