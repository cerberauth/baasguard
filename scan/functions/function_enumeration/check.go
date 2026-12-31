// Package functionenumeration implements FUNC-004: Cloud Function name
// enumeration. It reports the functions the internal discover check could
// tell apart by response, with the count and a redacted sample.
package functionenumeration

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("functions_function_enumeration", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	if checkbase.Ctx(target) == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}

	discovered := discover.Functions(store)
	if len(discovered) == 0 {
		return checkbase.NotVulnerable(0, "no functions distinguishable from the wordlist"), nil
	}
	sample := make([]string, 0, 3)
	for _, d := range discovered {
		if len(sample) >= 3 {
			break
		}
		sample = append(sample, d.Name)
	}
	return checkbase.Proven(checkbase.Vulnerable(0, fmt.Sprintf("%d functions", len(discovered)),
		fmt.Sprintf("function existence is distinguishable; discovered %d endpoint(s), e.g. %s", len(discovered), strings.Join(sample, ", "))), discovered[0].Exchange), nil
}
