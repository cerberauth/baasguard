// Package hosting assembles the Firebase Hosting check pack (Section 8).
// Checks() applies the Observation wrapper.
package hosting

import (
	"github.com/cerberauth/baasguard/scan/checkbase"
	initjsonleak "github.com/cerberauth/baasguard/scan/hosting/init_json_leak"
	missingsecurityheaders "github.com/cerberauth/baasguard/scan/hosting/missing_security_headers"
	nocdnratelimit "github.com/cerberauth/baasguard/scan/hosting/no_cdn_rate_limit"
	rewriteauthbypass "github.com/cerberauth/baasguard/scan/hosting/rewrite_auth_bypass"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		missingsecurityheaders.Check, // HOST-001
		rewriteauthbypass.Check,      // HOST-002
		initjsonleak.Check,           // HOST-003
		nocdnratelimit.Check,         // HOST-004
	}
}

// Checks returns the Hosting check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
