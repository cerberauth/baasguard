package refreshnotrevoked_test

import (
	"context"
	"testing"

	refreshnotrevoked "github.com/cerberauth/baasguard/scan/auth/refresh_not_revoked"
	sessionnotinvalidated "github.com/cerberauth/baasguard/scan/auth/session_not_invalidated"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runWith(t *testing.T, seed harnessx.Result, hasSeed bool) harnessx.Result {
	t.Helper()
	var store harnessx.ResultStore = harnessx.NewStaticResultStore()
	if hasSeed {
		seed.CheckID = sessionnotinvalidated.Check.ID
		store = harnessx.NewStaticResultStore(seed)
	}
	r, err := refreshnotrevoked.Check.Run(context.Background(), harnessx.Target{}, store)
	require.NoError(t, err)
	return r
}

func TestRefresh_VulnerableWhenSessionVulnerable(t *testing.T) {
	r := runWith(t, harnessx.Result{Data: checkbase.ProbeResult{Vulnerable: true}}, true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestRefresh_SafeWhenSessionSafe(t *testing.T) {
	r := runWith(t, harnessx.Result{Data: checkbase.ProbeResult{Vulnerable: false}}, true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestRefresh_SkippedWhenSessionSkipped(t *testing.T) {
	r := runWith(t, harnessx.Result{Skipped: true}, true)
	assert.True(t, r.Skipped)
}

func TestRefresh_SkippedWhenNoSessionResult(t *testing.T) {
	r := runWith(t, harnessx.Result{}, false)
	assert.True(t, r.Skipped)
}
