// Package apikeys assembles the API Keys & Project Configuration check pack
// (Section 7). Checks() applies the Observation wrapper.
package apikeys

import (
	gcpoverexposure "github.com/cerberauth/baasguard/scan/apikeys/gcp_overexposure"
	serviceaccountinrepo "github.com/cerberauth/baasguard/scan/apikeys/service_account_in_repo"
	serviceaccountkeyexposed "github.com/cerberauth/baasguard/scan/apikeys/service_account_key_exposed"
	unrestrictedapikey "github.com/cerberauth/baasguard/scan/apikeys/unrestricted_api_key"
	webconfiginjs "github.com/cerberauth/baasguard/scan/apikeys/web_config_in_js"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		unrestrictedapikey.Check,       // APIK-001
		serviceaccountinrepo.Check,     // APIK-002
		webconfiginjs.Check,            // APIK-003
		gcpoverexposure.Check,          // APIK-004
		serviceaccountkeyexposed.Check, // APIK-005
	}
}

// Checks returns the API Keys check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
