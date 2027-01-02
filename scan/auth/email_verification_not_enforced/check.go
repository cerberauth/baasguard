// Package emailverificationnotenforced implements AUTH-002: an unverified
// account reaching protected data. It is the cross-datastore view — it probes
// a write against each configured datastore (Firestore, RTDB) with an
// unverified token and reports those that accepted. Gated behind
// --allow-account-creation; the test account is deleted.
package emailverificationnotenforced

import (
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/google/uuid"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("auth_email_verification_not_enforced", checkYAML)

var Check = checkdef.NewCheck(Def, run, checkdef.WithSkip(checkbase.SkipAll(checkbase.SkipUnlessAPIKey(), checkbase.SkipUnlessAccountCreation())))

func run(ctx context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	sc := checkbase.Ctx(target)
	if sc == nil {
		return checkbase.Skipped(checkbase.ReasonOffline), nil
	}
	email, password := firebase.TestCredentials()
	id, _, err := sc.SignUp(ctx, email, password)
	if err != nil {
		return checkbase.Skipped(skipreason.New(skipreason.DependencyFailed, "could not create a test account: "+err.Error())), nil
	}
	defer func() { _ = sc.DeleteAccount(ctx, id.IDToken) }()

	var accepted []string
	var proof *harnessx.Exchange

	// Firestore write with the unverified token.
	if sc.Target.ProjectID != "" {
		resp, docName, cerr := sc.FirestoreCreate(ctx, "__baasguard_canary", id.IDToken, firebase.CanaryStringField(uuid.NewString()+" do-not-use"))
		if cerr == nil && firebase.StatusOK(resp.StatusCode) {
			accepted = append(accepted, "Firestore")
			proof = resp.Exchange
			if !sc.Opts.NoCleanup && docName != "" {
				_, _ = sc.FirestoreDelete(ctx, docName, id.IDToken)
			}
		}
	}

	// RTDB write with the unverified token.
	if sc.Target.NormalizedDatabaseURL() != "" {
		path := firebase.RTDBCanaryPath + "/" + uuid.NewString()
		resp, rerr := sc.RTDBPut(ctx, path, id.IDToken, []byte(`{"marker":"do-not-use"}`))
		if rerr == nil && firebase.StatusOK(resp.StatusCode) {
			accepted = append(accepted, "RTDB")
			proof = resp.Exchange
			if !sc.Opts.NoCleanup {
				_, _ = sc.RTDBDelete(ctx, path, id.IDToken)
			}
		}
	}

	if len(accepted) == 0 {
		return checkbase.NotVulnerable(0, "unverified account's writes were denied — email verification appears enforced"), nil
	}
	return checkbase.Proven(checkbase.Vulnerable(0, strings.Join(accepted, ","),
		fmt.Sprintf("unverified account wrote to %s — email_verified is not enforced before data access", strings.Join(accepted, " and "))), proof), nil
}
