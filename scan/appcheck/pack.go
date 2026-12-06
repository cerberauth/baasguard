// Package appcheck assembles the Firebase App Check check pack (Section 9).
// The internal probe check tests per-service enforcement once; APPCHECK-001
// and APPCHECK-003 read its result from the harnessx.ResultStore.
package appcheck

import (
	debugtokeninprod "github.com/cerberauth/baasguard/scan/appcheck/debug_token_in_prod"
	notenabledany "github.com/cerberauth/baasguard/scan/appcheck/not_enabled_any"
	partialenforcementgap "github.com/cerberauth/baasguard/scan/appcheck/partial_enforcement_gap"
	"github.com/cerberauth/baasguard/scan/appcheck/probe"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		probe.Check,                 // internal: per-service App Check probe
		notenabledany.Check,         // APPCHECK-001
		debugtokeninprod.Check,      // APPCHECK-002
		partialenforcementgap.Check, // APPCHECK-003
	}
}

// Checks returns the App Check check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
