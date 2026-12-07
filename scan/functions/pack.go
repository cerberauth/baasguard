// Package functions assembles the Cloud Functions for Firebase check pack
// (Section 5). The internal discover check enumerates functions once and
// returns them as its result; the other checks read that discovery back from
// the harnessx.ResultStore. Checks() applies the Observation wrapper.
package functions

import (
	"github.com/cerberauth/baasguard/scan/checkbase"
	adminsdkbroad "github.com/cerberauth/baasguard/scan/functions/admin_sdk_broad"
	autoscalingdos "github.com/cerberauth/baasguard/scan/functions/autoscaling_dos"
	callablenoappcheck "github.com/cerberauth/baasguard/scan/functions/callable_no_appcheck"
	callablenoauth "github.com/cerberauth/baasguard/scan/functions/callable_no_auth"
	corsmisconfig "github.com/cerberauth/baasguard/scan/functions/cors_misconfig"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	functionenumeration "github.com/cerberauth/baasguard/scan/functions/function_enumeration"
	httpnoauth "github.com/cerberauth/baasguard/scan/functions/http_no_auth"
	prototypepollution "github.com/cerberauth/baasguard/scan/functions/prototype_pollution"
	queryinjection "github.com/cerberauth/baasguard/scan/functions/query_injection"
	secretsinerrors "github.com/cerberauth/baasguard/scan/functions/secrets_in_errors"
	"github.com/cerberauth/baasguard/scan/functions/ssrf"
	triggerloop "github.com/cerberauth/baasguard/scan/functions/trigger_loop"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		discover.Check,            // internal: function discovery the others read
		functionenumeration.Check, // FUNC-004
		httpnoauth.Check,          // FUNC-001
		callablenoauth.Check,      // FUNC-002
		callablenoappcheck.Check,  // FUNC-003
		ssrf.Check,                // FUNC-005
		queryinjection.Check,      // FUNC-006
		secretsinerrors.Check,     // FUNC-007
		autoscalingdos.Check,      // FUNC-008
		triggerloop.Check,         // FUNC-009
		adminsdkbroad.Check,       // FUNC-010
		prototypepollution.Check,  // FUNC-011
		corsmisconfig.Check,       // FUNC-012
	}
}

// Checks returns the Functions check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
