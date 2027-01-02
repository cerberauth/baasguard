// Package fieldexposure implements FS-005: sensitive-looking fields returned in
// a readable document. Heuristic key-name match only — tentative, for manual
// review. Uses the lowest-privilege identity available, else unauthenticated.
package fieldexposure

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_field_exposure", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}

	idToken := ""
	who := "unauthenticated"
	if id, ok := sc.LowestPrivIdentity(); ok {
		idToken, who = id.IDToken, id.Name
	}

	exp, found, err := sc.ProbeSensitiveFields(ctx, idToken, sc.Opts.CollectionWordlist())
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !found {
		return checkbase.NotVulnerable(0, "no readable document with sensitive-looking fields"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(0, firebase.JoinKeys(exp.Keys),
		fmt.Sprintf("TENTATIVE: document in %q readable as %s exposes sensitive-looking fields [%s] — verify field-level access intent (key-name heuristic; values not inspected)",
			exp.Collection, who, firebase.JoinKeys(exp.Keys))), exp.Exchange), nil
}
