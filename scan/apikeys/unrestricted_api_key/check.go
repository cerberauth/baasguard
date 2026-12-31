// Package unrestrictedapikey implements APIK-001: a Firebase Web API key with
// no referrer/app/service restriction. It sends a request bearing a foreign
// Referer and checks whether a key restriction blocks it.
package unrestrictedapikey

import (
	"context"
	_ "embed"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("apikeys_unrestricted_api_key", checkYAML)

const foreignReferer = "https://baasguard-unauthorized.example/"

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipUnlessAPIKey()))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	res, err := sc.ProbeAPIKeyRestriction(ctx, foreignReferer)
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if res.Blocked {
		return checkbase.NotVulnerable(res.Status, "key restriction enforced: "+res.Reason), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(res.Status, "unrestricted-key",
		"the Web API key was accepted from an arbitrary Referer with no referrer/app/service restriction — restrict the key to your origins/apps in the Google Cloud console"), res.Exchange), nil
}
