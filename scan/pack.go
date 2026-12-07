// Package scan is the BaaSGuard check pack: every Firebase check, across all
// nine sections, under the `firebase.` ID namespace. It follows the harnessx
// check-pack contract, so another harnessx scanner (vulnapi, ...) can embed it
// with harnessx/embed:
//
//   - NewScanContext builds the pack context every check reads from
//     harnessx.Target.Data.
//   - Checks returns the checks, plumbing checks marked internal and
//     vulnerable probes reported as Observations (BuildChecks, without
//     Observations, is what the CLI reports from).
//   - CheckDefs returns the reportable checks' metadata.
package scan

import (
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/apikeys"
	"github.com/cerberauth/baasguard/scan/appcheck"
	"github.com/cerberauth/baasguard/scan/auth"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/firestore"
	"github.com/cerberauth/baasguard/scan/functions"
	"github.com/cerberauth/baasguard/scan/hosting"
	"github.com/cerberauth/baasguard/scan/remoteconfig"
	"github.com/cerberauth/baasguard/scan/rtdb"
	"github.com/cerberauth/baasguard/scan/storage"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

// NewScanContext builds the pack context for target. See
// firebase.NewScanContext.
func NewScanContext(target firebase.Target, opts firebase.Options) *firebase.ScanContext {
	return firebase.NewScanContext(target, opts)
}

// BuildChecks returns every BaaSGuard check across all nine sections, in
// dependency order, without the Observation wrapper: each vulnerable check
// carries its finding only as a checkbase.ProbeResult on Result.Data. The CLI
// registers these with the reportx reporter, which reads that data; reporting
// Observations too would list every finding twice. Use Checks to embed the
// pack.
func BuildChecks() []harnessx.Check {
	var all []harnessx.Check
	for _, pack := range [][]harnessx.Check{
		firestore.BuildChecks(),
		rtdb.BuildChecks(),
		auth.BuildChecks(),
		storage.BuildChecks(),
		functions.BuildChecks(),
		remoteconfig.BuildChecks(),
		apikeys.BuildChecks(),
		hosting.BuildChecks(),
		appcheck.BuildChecks(),
	} {
		all = append(all, pack...)
	}
	return all
}

// Checks returns the check pack: every BaaSGuard check, in dependency order,
// with vulnerable probes reported as Observations, ready to register in a
// harnessx engine or to embed with harnessx/embed.
func Checks() []harnessx.Check {
	checks := BuildChecks()
	for i, c := range checks {
		checks[i] = checkbase.WithObservations(c)
	}
	return checks
}

// CheckDefs returns the metadata (name, description, link, CVSS, CWE, OWASP,
// tags) of every reportable check, keyed by CheckID, for reporters to enrich
// findings. Internal plumbing checks are left out.
func CheckDefs() map[harnessx.CheckID]checkdef.CheckDef {
	checks := Checks()
	defs := make(map[harnessx.CheckID]checkdef.CheckDef, len(checks))
	for _, c := range checks {
		if c.Internal {
			continue
		}
		defs[c.ID] = checkdef.CheckDef{
			ID:          string(c.ID),
			Name:        c.Name,
			Description: c.Description,
			Link:        c.Link,
			Tags:        c.Tags,
			CVSSVector:  c.CVSSVector,
			CVSSScore:   c.CVSSScore,
			CWEID:       c.CWEID,
			CAPECID:     c.CAPECID,
			OWASP:       c.OWASP,
		}
	}
	return defs
}
