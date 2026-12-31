// Package sensitiveparameters implements RC-002: secret-shaped Remote Config
// parameters. It scans the entries returned by the internal fetch check by key
// name and by value shape, masking any secret before reporting.
package sensitiveparameters

import (
	"context"
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/remoteconfig/fetch"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("remoteconfig_sensitive_parameters", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	if checkbase.Ctx(target) == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	f, reason := fetch.Get(store)
	if reason != "" {
		return checkbase.Skipped(reason), nil
	}
	if !f.Accepted {
		return checkbase.Skipped("Remote Config fetch was rejected"), nil
	}
	flagged := map[string]bool{}
	// A value shaped like a secret is a stronger signal than the name alone.
	confidence := harnessx.ConfidenceTentative
	for key, val := range f.Entries {
		secret := firebase.LooksSecret(val)
		if secret {
			confidence = ""
		}
		if secret || firebase.SensitiveKey(key) {
			flagged[key] = true
		}
	}
	if len(flagged) == 0 {
		return checkbase.NotVulnerable(0, "no sensitive-looking Remote Config parameters"), nil
	}
	keys := make([]string, 0, len(flagged))
	for k := range flagged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return checkbase.Proven(checkbase.VulnerableAs(confidence, 0, strings.Join(keys, ", "),
		fmt.Sprintf("Remote Config exposes credential/kill-switch-shaped parameter(s) to clients: [%s] (values masked)", strings.Join(keys, ", "))), f.Exchange), nil
}
