package appchecknotenforced_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	appchecknotenforced "github.com/cerberauth/baasguard/scan/auth/appcheck_not_enforced"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, status int, body string) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := appchecknotenforced.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestAppCheck_VulnerableWhenAnswered(t *testing.T) {
	pr := run(t, newCtx(t, http.StatusOK, `{"allProviders":[]}`))
	assert.True(t, pr.Vulnerable)
}

func TestAppCheck_SafeWhenEnforced(t *testing.T) {
	pr := run(t, newCtx(t, http.StatusForbidden, `{"error":{"message":"App Check token is required"}}`))
	assert.False(t, pr.Vulnerable)
}
