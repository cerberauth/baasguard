// Package missingvalidate implements RTDB-006: structurally unexpected writes
// accepted (missing .validate). Aggressive-only, writes capped at ~1 KB into
// the canary path, cleaned up. Only meaningful once RTDB-002 proved writes open.
package missingvalidate

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicwrite "github.com/cerberauth/baasguard/scan/rtdb/root_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_missing_validate", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessDatabaseURL(), checkbase.SkipUnlessAggressive())))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if w, ok := harnessx.GetData[checkbase.ProbeResult](store, rootpublicwrite.Check.ID); !ok || !w.Vulnerable {
		return checkbase.Skipped("writes are not open (RTDB-002) — cannot test .validate"), nil
	}

	path := firebase.RTDBCanaryPath + "/validate-" + uuid.NewString()
	payloads := map[string][]byte{
		"array_where_object": []byte(`[1,2,3]`),
		"oversized_string":   []byte(`"` + strings.Repeat("A", 1024) + `"`),
	}
	defer func() {
		if !sc.Opts.NoCleanup {
			_, _ = sc.RTDBDelete(ctx, path, "")
		}
	}()

	for name, body := range payloads {
		resp, err := sc.RTDBPut(ctx, path, "", body)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if firebase.StatusOK(resp.StatusCode) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, name,
				fmt.Sprintf("structurally unexpected write (%s) accepted — no .validate constraint", name)), resp.Exchange), nil
		}
	}
	return checkbase.NotVulnerable(0, "unexpected structures rejected — .validate appears present"), nil
}
