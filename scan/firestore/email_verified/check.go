// Package emailverified implements FS-008: an unverified account gaining data
// access. Creates a throwaway unverified account, probes a write, and deletes
// the account afterward. Gated behind --allow-account-creation.
package emailverified

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("firestore_email_verified", checkYAML)

const canaryCollection = "__baasguard_canary"

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessProjectID(), checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAccountCreation())))

func run(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	if w, ok := harnessx.GetData[checkbase.ProbeResult](store, globalpublicwrite.Check.ID); ok && w.Vulnerable {
		return checkbase.Skipped("writes are globally open (FS-002) — email-verification gate is moot"), nil
	}

	email, password := firebase.TestCredentials()
	id, _, err := sc.SignUp(ctx, email, password)
	if err != nil {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "could not create a test account: "+err.Error())), nil
	}
	// The account is unverified (we never confirm the email). Clean it up.
	defer func() { _ = sc.DeleteAccount(ctx, id.IDToken) }()

	marker := uuid.NewString() + " do-not-use"
	resp, docName, err := sc.FirestoreCreate(ctx, canaryCollection, id.IDToken, firebase.CanaryStringField(marker))
	if err != nil {
		return checkbase.Errored(err), nil
	}
	if !firebase.StatusOK(resp.StatusCode) {
		return checkbase.NotVulnerable(resp.StatusCode, "unverified account's write was denied — verification likely enforced"), nil
	}
	idx := sc.RegisterCanary("firestore", docName)
	if !sc.Opts.NoCleanup && docName != "" {
		if dr, derr := sc.FirestoreDelete(ctx, docName, id.IDToken); derr == nil && firebase.StatusOK(dr.StatusCode) {
			sc.MarkCanaryDeleted(idx)
		}
	}
	return checkbase.Proven(checkbase.Vulnerable(resp.StatusCode, firebase.RedactRef(docName),
		fmt.Sprintf("unverified account wrote %s — rules do not enforce email_verified", firebase.RedactRef(docName))), resp.Exchange), nil
}
