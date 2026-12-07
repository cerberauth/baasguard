// Package storage assembles the Cloud Storage for Firebase check pack
// (Section 4). Every check reads a *firebase.ScanContext from
// harnessx.Target.Data; Checks() applies the Observation wrapper.
package storage

import (
	"github.com/cerberauth/baasguard/scan/checkbase"
	contenttypenotvalidated "github.com/cerberauth/baasguard/scan/storage/contenttype_not_validated"
	defaultbucketexposed "github.com/cerberauth/baasguard/scan/storage/default_bucket_exposed"
	insecuredownloadurls "github.com/cerberauth/baasguard/scan/storage/insecure_download_urls"
	missingownership "github.com/cerberauth/baasguard/scan/storage/missing_ownership"
	nocorsrestriction "github.com/cerberauth/baasguard/scan/storage/no_cors_restriction"
	nofilesizelimit "github.com/cerberauth/baasguard/scan/storage/no_filesize_limit"
	nofiletypevalidation "github.com/cerberauth/baasguard/scan/storage/no_filetype_validation"
	predictablepathenum "github.com/cerberauth/baasguard/scan/storage/predictable_path_enum"
	publicreadwrite "github.com/cerberauth/baasguard/scan/storage/public_read_write"
	testmoderules "github.com/cerberauth/baasguard/scan/storage/test_mode_rules"
	"github.com/cerberauth/harnessx"
)

// BuildChecks returns the checks in dependency order without the Observation
// wrapper, for a CLI that reports their ProbeResult data itself. Use Checks to
// embed the pack.
func BuildChecks() []harnessx.Check {
	return []harnessx.Check{
		publicreadwrite.Check,         // STOR-001
		testmoderules.Check,           // STOR-002
		missingownership.Check,        // STOR-003
		nofiletypevalidation.Check,    // STOR-004
		nofilesizelimit.Check,         // STOR-005
		contenttypenotvalidated.Check, // STOR-006
		predictablepathenum.Check,     // STOR-007
		insecuredownloadurls.Check,    // STOR-008
		nocorsrestriction.Check,       // STOR-009
		defaultbucketexposed.Check,    // STOR-010
	}
}

// Checks returns the Storage check pack with the Observation wrapper applied.
func Checks() []harnessx.Check {
	raw := BuildChecks()
	out := make([]harnessx.Check, len(raw))
	for i, c := range raw {
		out[i] = checkbase.WithObservations(c)
	}
	return out
}
