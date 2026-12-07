// Package rtdb assembles the Realtime Database check pack (Section 2). Every
// check reads a *firebase.ScanContext from harnessx.Target.Data; Checks()
// applies the Observation wrapper for embedding in a harnessx engine.
package rtdb

import (
	"github.com/cerberauth/baasguard/scan/checkbase"
	cascadetrap "github.com/cerberauth/baasguard/scan/rtdb/cascade_trap"
	indexonsensitive "github.com/cerberauth/baasguard/scan/rtdb/indexon_sensitive"
	missingvalidate "github.com/cerberauth/baasguard/scan/rtdb/missing_validate"
	noreadratelimit "github.com/cerberauth/baasguard/scan/rtdb/no_read_rate_limit"
	rootpublicread "github.com/cerberauth/baasguard/scan/rtdb/root_public_read"
	rootpublicwrite "github.com/cerberauth/baasguard/scan/rtdb/root_public_write"
	shallowenumeration "github.com/cerberauth/baasguard/scan/rtdb/shallow_enumeration"
	unauthrestendpoint "github.com/cerberauth/baasguard/scan/rtdb/unauth_rest_endpoint"
	wildcardoverbroad "github.com/cerberauth/baasguard/scan/rtdb/wildcard_overbroad"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		rootpublicread.Check,     // RTDB-001
		rootpublicwrite.Check,    // RTDB-002
		unauthrestendpoint.Check, // RTDB-003
		cascadetrap.Check,        // RTDB-004
		wildcardoverbroad.Check,  // RTDB-005
		missingvalidate.Check,    // RTDB-006
		noreadratelimit.Check,    // RTDB-007
		shallowenumeration.Check, // RTDB-008
		indexonsensitive.Check,   // RTDB-009
	}
}

// Checks returns the RTDB check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
