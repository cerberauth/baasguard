// Package crossprojecttoken implements FS-009: over-broad `auth != null`. With
// a foreign-project token it tests cross-project acceptance; without one it
// downgrades to "any authenticated/anonymous user can read".
package crossprojecttoken

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_cross_project_token", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessProjectID()))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if read, ok := harnessx.GetData[checkbase.ProbeResult](store, globalpublicread.Check.ID); ok && read.Vulnerable {
		return checkbase.Skipped("unauthenticated read already open (FS-001) — auth-level over-grant is moot"), nil
	}

	collections := sc.Opts.CollectionWordlist()

	// Preferred: a foreign-project token must be rejected by a project that
	// validates token issuer; acceptance is the finding.
	if sc.Opts.ForeignToken != "" {
		open, found, err := sc.ProbeOpenRead(ctx, sc.Opts.ForeignToken, collections)
		if err != nil {
			return checkbase.Errored(err), nil
		}
		if found {
			return checkbase.Proven(checkbase.Vulnerable(open.Status, open.Collection,
				fmt.Sprintf("a foreign-project token read collection %q — rules accept tokens not issued by this project", open.Collection)), open.Exchange), nil
		}
		return checkbase.NotVulnerable(0, "foreign-project token rejected"), nil
	}

	// Fallback: any authenticated (or anonymous) identity reading where
	// unauthenticated could not is an over-broad auth != null rule.
	token, who := "", ""
	if id, ok := sc.LowestPrivIdentity(); ok {
		token, who = id.IDToken, id.Name
	} else if sc.Target.APIKey != "" {
		anon, _, err := sc.Anon(ctx)
		if err != nil {
			return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "no foreign token, no identity, and anonymous sign-up unavailable: "+err.Error())), nil
		}
		token, who = anon.IDToken, "anonymous"
	} else {
		return checkbase.Skipped(skipreason.New(skipreason.MissingCredential, "no foreign token and no way to obtain an authenticated identity")), nil
	}

	open, found, err := sc.ProbeOpenRead(ctx, token, collections)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !found {
		return checkbase.NotVulnerable(0, "authenticated read denied — access appears ownership-scoped"), nil
	}
	// denied without credentials, allowed with them: the read is repeated
	if _, stillOpen, err := sc.ProbeOpenRead(ctx, token, []string{open.Collection}); err == nil && !stillOpen {
		return checkbase.NotVulnerable(0, "authenticated read denied on a second try"), nil
	}
	return checkbase.Proven(checkbase.VulnerableAs(harnessx.ConfidenceTentative, open.Status, open.Collection,
		fmt.Sprintf("any %s user read collection %q where unauthenticated was denied — tighten to ownership checks", who, open.Collection)), open.Exchange), nil
}
