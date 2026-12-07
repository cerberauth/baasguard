// Package remoteconfig assembles the Remote Config check pack (Section 6).
// The internal fetch check fetches once; RC-001..RC-003 read its result from
// the harnessx.ResultStore. Checks() applies the Observation wrapper.
package remoteconfig

import (
	"github.com/cerberauth/baasguard/scan/checkbase"
	conditionalvaluesexposed "github.com/cerberauth/baasguard/scan/remoteconfig/conditional_values_exposed"
	"github.com/cerberauth/baasguard/scan/remoteconfig/fetch"
	fetchnoappcheck "github.com/cerberauth/baasguard/scan/remoteconfig/fetch_no_appcheck"
	noparametervalidation "github.com/cerberauth/baasguard/scan/remoteconfig/no_parameter_validation"
	sensitiveparameters "github.com/cerberauth/baasguard/scan/remoteconfig/sensitive_parameters"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		fetch.Check,                    // internal: one Remote Config fetch
		fetchnoappcheck.Check,          // RC-001
		sensitiveparameters.Check,      // RC-002
		conditionalvaluesexposed.Check, // RC-003
		noparametervalidation.Check,    // RC-004
	}
}

// Checks returns the Remote Config check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
