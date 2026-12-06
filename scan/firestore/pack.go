// Package firestore assembles the Cloud Firestore check pack (Section 1 of the
// BaaSGuard spec). Checks is the reusable entry point: every check reads a
// *firebase.ScanContext from harnessx.Target.Data and reports vulnerable
// probes as Observations, so the pack can be embedded in any harnessx engine
// (mirroring jwtop's crack.Checks()).
package firestore

import (
	"github.com/cerberauth/baasguard/scan/checkbase"
	crossprojecttoken "github.com/cerberauth/baasguard/scan/firestore/cross_project_token"
	crossuseroverwrite "github.com/cerberauth/baasguard/scan/firestore/cross_user_overwrite"
	emailverified "github.com/cerberauth/baasguard/scan/firestore/email_verified"
	expiredtestmode "github.com/cerberauth/baasguard/scan/firestore/expired_test_mode"
	fieldexposure "github.com/cerberauth/baasguard/scan/firestore/field_exposure"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	pathtraversal "github.com/cerberauth/baasguard/scan/firestore/path_traversal"
	recursivewildcard "github.com/cerberauth/baasguard/scan/firestore/recursive_wildcard"
	toctourace "github.com/cerberauth/baasguard/scan/firestore/toctou_race"
	typeconfusion "github.com/cerberauth/baasguard/scan/firestore/type_confusion"
	unrestrictedlist "github.com/cerberauth/baasguard/scan/firestore/unrestricted_list"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		globalpublicread.Check,   // FS-001
		globalpublicwrite.Check,  // FS-002
		expiredtestmode.Check,    // FS-003
		crossuseroverwrite.Check, // FS-004
		fieldexposure.Check,      // FS-005
		recursivewildcard.Check,  // FS-006
		typeconfusion.Check,      // FS-007
		emailverified.Check,      // FS-008
		crossprojecttoken.Check,  // FS-009
		toctourace.Check,         // FS-010
		pathtraversal.Check,      // FS-011
		unrestrictedlist.Check,   // FS-012
	}
}

// Checks returns the Firestore check pack with the Observation wrapper applied,
// ready to register in a harnessx engine.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
