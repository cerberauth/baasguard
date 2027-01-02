// Package typeconfusion implements FS-007: existence-only validation bypass via
// unexpected field types. Aggressive-only, capped at a few benign payloads,
// each cleaned up. Skipped when FS-002 already proved writes are globally open
// (then the finding would be redundant).
package typeconfusion

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_type_confusion", checkYAML)

// CanaryCollection isolates the odd-typed canary writes.
const CanaryCollection = "__baasguard_canary"

// markerField is the field every payload carries so canary documents are
// recognisable.
const markerField = "marker"

// stringValue is the Firestore REST type key of a string field.
const stringValue = "stringValue"

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessProjectID(), checkbase.SkipUnlessAggressive())))

// oddTypedPayloads returns at most three structurally-unexpected documents.
func oddTypedPayloads(uid string) map[string][]byte {
	owner := uid
	if owner == "" {
		owner = "anon"
	}
	marker := "do-not-use " + uuid.NewString()
	build := func(fields map[string]any) []byte {
		b, _ := json.Marshal(map[string]any{"fields": fields})
		return b
	}
	return map[string][]byte{
		// owner as an array containing the uid (bypasses owner == uid checks)
		"owner_as_array": build(map[string]any{
			markerField: map[string]any{stringValue: marker},
			"owner":     map[string]any{"arrayValue": map[string]any{"values": []any{map[string]any{stringValue: owner}}}},
		}),
		// a map where a scalar is expected
		"map_where_scalar": build(map[string]any{
			markerField: map[string]any{stringValue: marker},
			"isAdmin":   map[string]any{"mapValue": map[string]any{"fields": map[string]any{"x": map[string]any{"booleanValue": true}}}},
		}),
		// an integer where a string is expected
		"int_where_string": build(map[string]any{
			markerField: map[string]any{"integerValue": "42"},
		}),
	}
}

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if w, ok := harnessx.GetData[checkbase.ProbeResult](store, globalpublicwrite.Check.ID); ok && w.Vulnerable {
		return checkbase.Skipped("writes are globally open (FS-002) — type-confusion would be redundant"), nil
	}

	idToken, uid := "", ""
	if id, ok := sc.LowestPrivIdentity(); ok {
		idToken, uid = id.IDToken, id.LocalID
	}

	for name, body := range oddTypedPayloads(uid) {
		resp, docName, err := sc.FirestoreCreate(ctx, CanaryCollection, idToken, body)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if !firebase.StatusOK(resp.StatusCode) {
			continue
		}
		idx := sc.RegisterCanary("firestore", docName)
		if !sc.Opts.NoCleanup && docName != "" {
			if dr, derr := sc.FirestoreDelete(ctx, docName, idToken); derr == nil && firebase.StatusOK(dr.StatusCode) {
				sc.MarkCanaryDeleted(idx)
			}
		}
		return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, name,
			fmt.Sprintf("TENTATIVE: unexpected-type write (%s) accepted — rules may validate field existence but not type", name)), resp.Exchange), nil
	}
	return checkbase.NotVulnerable(0, "unexpected-type writes rejected"), nil
}
