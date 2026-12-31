// Package checkbase holds the shared plumbing every BaaSGuard check reuses:
// the ProbeResult type (aliased from reportx so results render the same as
// jwtop's), the context accessor that reads the *firebase.ScanContext back off
// harnessx.Target.Data, the skip decisions the checks share (offline,
// aggressive-gated, identity-gated), and the Observation wrapper that makes a
// vulnerable result surface as a harnessx.Observation per the check-pack
// contract.
package checkbase

import (
	"context"
	"strconv"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/x/reportx/harnessreport"
)

// ProbeResult is one check's outcome, aliased from reportx so BaaSGuard,
// jwtop and vulnapi all report through the same shape.
type ProbeResult = harnessreport.Result

// Ctx reads the shared *firebase.ScanContext from a harnessx.Target.
func Ctx(target harnessx.Target) *firebase.ScanContext {
	sc, _ := target.Data.(*firebase.ScanContext)
	return sc
}

// Vulnerable builds a vulnerable ProbeResult result.
func Vulnerable(status int, payload, extra string) harnessx.Result {
	return harnessx.DataResult(ProbeResult{
		Vulnerable: true,
		Status:     status,
		Payload:    payload,
		Extra:      extra,
	})
}

// VulnerableAs is Vulnerable with a confidence other than the check's default,
// for an outcome more or less certain than usual.
func VulnerableAs(confidence harnessx.Confidence, status int, payload, extra string) harnessx.Result {
	return harnessx.DataResult(ProbeResult{
		Vulnerable: true,
		Status:     status,
		Payload:    payload,
		Extra:      extra,
		Confidence: confidence,
	})
}

// NotVulnerable builds a non-vulnerable (passed) result carrying status/extra
// for dependent checks.
func NotVulnerable(status int, extra string) harnessx.Result {
	return harnessx.DataResult(ProbeResult{Status: status, Extra: extra})
}

// Skipped builds a skipped result with reason.
func Skipped(reason string) harnessx.Result {
	return harnessx.Result{Skipped: true, SkipReason: reason}
}

// Errored wraps err as a result that fails the check.
func Errored(err error) harnessx.Result {
	r := harnessx.DataResult(ProbeResult{Err: err})
	r.Err = err
	return r
}

// Info builds a non-vulnerable informational result whose note is carried in
// Extra. Used for 🚫 out-of-scope "manual review" items so coverage is visible.
func Info(note string) harnessx.Result {
	return harnessx.DataResult(ProbeResult{Extra: note})
}

// WithObservations returns c reporting a vulnerable ProbeResult as an
// Observation, as the check-pack contract requires, while keeping the
// ProbeResult on Result.Data for dependent checks. Copied in spirit from
// jwtop's checkbase.WithObservations.
func WithObservations(c harnessx.Check) harnessx.Check {
	if c.Run != nil {
		run := c.Run
		c.Run = func(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, target, store)
			return observe(c, r), err
		}
	}
	if c.RunVariant != nil {
		run := c.RunVariant
		c.RunVariant = func(ctx context.Context, target harnessx.Target, variant string, store harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, target, variant, store)
			return observe(c, r), err
		}
	}
	return c
}

func observe(c harnessx.Check, r harnessx.Result) harnessx.Result {
	pr, ok := harnessx.DataAs[ProbeResult](r)
	if !ok || !pr.Vulnerable {
		return r
	}
	title := pr.Name
	if title == "" {
		title = c.Name
	}
	obs := harnessx.Observation{
		Title:       title,
		Description: c.Description,
		Evidence:    pr.Payload,
		Confidence:  pr.Confidence,
		Exchange:    pr.Exchange,
		Baseline:    pr.Baseline,
	}
	if pr.Status != 0 || pr.Extra != "" {
		obs.Metadata = map[string]string{}
		if pr.Status != 0 {
			obs.Metadata["status"] = strconv.Itoa(pr.Status)
		}
		if pr.Extra != "" {
			obs.Metadata["extra"] = pr.Extra
		}
	}
	r.Observations = append(append([]harnessx.Observation(nil), r.Observations...), obs)
	return r
}
