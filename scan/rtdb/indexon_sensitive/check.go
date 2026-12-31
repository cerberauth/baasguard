// Package indexonsensitive implements RTDB-009: inferring that a sensitive
// field is indexed/queryable from an orderBy query returning 200 rather than
// 400 "Index not defined". Tentative; capped at a few fields.
package indexonsensitive

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("rtdb_indexon_sensitive", checkYAML)

// sensitiveFields is the capped set of field names probed for indexing.
var sensitiveFields = []string{"email", "phone", "token", "ssn", "role"}

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessDatabaseURL()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	token := ""
	if id, ok := sc.LowestPrivIdentity(); ok {
		token = id.IDToken
	}

	queried := false
	for _, field := range sensitiveFields {
		resp, err := sc.RTDBOrderBy(ctx, "", token, field)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		// A denial means we cannot query this node at all — not an index signal.
		if firebase.StatusDenied(resp.StatusCode) {
			continue
		}
		queried = true
		if firebase.StatusOK(resp.StatusCode) {
			return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, field,
				fmt.Sprintf("TENTATIVE: orderBy %q returned 200 (not 400 'Index not defined') — field appears indexed/queryable", field)), resp.Exchange), nil
		}
		// 400 with "Index not defined" is the healthy case for an un-indexed field.
		if resp.StatusCode == 400 && strings.Contains(strings.ToLower(string(resp.Body)), "index") {
			continue
		}
	}
	if !queried {
		return checkbase.Skipped("no readable node to run an orderBy query against"), nil
	}
	return checkbase.NotVulnerable(0, "no sensitive field was found indexed/queryable"), nil
}
