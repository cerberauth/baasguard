// Package smspumping implements AUTH-009. Sending SMS costs money and harms
// recipients, so BaaSGuard NEVER triggers real SMS. It emits a manual-review
// item; a single verification code is only ever sent when --allow-sms and an
// operator-owned number are explicitly provided (not implemented as an active
// loop here by design).
package smspumping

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

var Def = findings.Catalog.MustParseCheckDefYAML("auth_sms_pumping", checkYAML)

var Check = checkdef.NewCheck(Def, run)

func run(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
	return checkbase.Info("MANUAL REVIEW: if phone authentication is enabled, verify send-rate limits and SMS region controls. BaaSGuard does not send SMS (toll fraud / recipient harm). Never loop sendVerificationCode."), nil
}
