// Package auth assembles the Firebase Authentication (Identity Toolkit) check
// pack (Section 3). Every check reads a *firebase.ScanContext from
// harnessx.Target.Data; Checks() applies the Observation wrapper.
package auth

import (
	accountenumeration "github.com/cerberauth/baasguard/scan/auth/account_enumeration"
	anonymousauthenabled "github.com/cerberauth/baasguard/scan/auth/anonymous_auth_enabled"
	appchecknotenforced "github.com/cerberauth/baasguard/scan/auth/appcheck_not_enforced"
	dynamiclinksdeprecated "github.com/cerberauth/baasguard/scan/auth/dynamic_links_deprecated"
	emailverificationnotenforced "github.com/cerberauth/baasguard/scan/auth/email_verification_not_enforced"
	emailverifiedmissingrules "github.com/cerberauth/baasguard/scan/auth/email_verified_missing_rules"
	googlesigninnodomain "github.com/cerberauth/baasguard/scan/auth/google_signin_no_domain"
	nobruteforceratelimit "github.com/cerberauth/baasguard/scan/auth/no_bruteforce_ratelimit"
	oauthopenredirect "github.com/cerberauth/baasguard/scan/auth/oauth_open_redirect"
	overprivilegedcustomtoken "github.com/cerberauth/baasguard/scan/auth/overprivileged_custom_token"
	refreshnotrevoked "github.com/cerberauth/baasguard/scan/auth/refresh_not_revoked"
	selfregistrationopen "github.com/cerberauth/baasguard/scan/auth/self_registration_open"
	sessionnotinvalidated "github.com/cerberauth/baasguard/scan/auth/session_not_invalidated"
	smspumping "github.com/cerberauth/baasguard/scan/auth/sms_pumping"
	weakpasswordpolicy "github.com/cerberauth/baasguard/scan/auth/weak_password_policy"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		anonymousauthenabled.Check,         // AUTH-001
		emailverificationnotenforced.Check, // AUTH-002
		selfregistrationopen.Check,         // AUTH-003
		weakpasswordpolicy.Check,           // AUTH-004
		accountenumeration.Check,           // AUTH-005
		nobruteforceratelimit.Check,        // AUTH-006
		overprivilegedcustomtoken.Check,    // AUTH-007
		oauthopenredirect.Check,            // AUTH-008
		smspumping.Check,                   // AUTH-009
		emailverifiedmissingrules.Check,    // AUTH-010
		googlesigninnodomain.Check,         // AUTH-011
		sessionnotinvalidated.Check,        // AUTH-012
		refreshnotrevoked.Check,            // AUTH-013
		appchecknotenforced.Check,          // AUTH-014
		dynamiclinksdeprecated.Check,       // AUTH-015
	}
}

// Checks returns the Auth check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
