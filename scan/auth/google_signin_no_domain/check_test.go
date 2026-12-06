package googlesigninnodomain_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	googlesigninnodomain "github.com/cerberauth/baasguard/scan/auth/google_signin_no_domain"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, providers string, expectedDomain string) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"allProviders":[` + providers + `]}`))
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{ExpectedDomain: expectedDomain})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := googlesigninnodomain.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestGoogle_VulnerableWhenEnabledWithExpectedDomain(t *testing.T) {
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, newCtx(t, `"google.com"`, "example.com")))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestGoogle_InfoWhenEnabledWithoutHint(t *testing.T) {
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, newCtx(t, `"google.com"`, "")))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "Google Sign-In is enabled")
}

func TestGoogle_SafeWhenNotEnabled(t *testing.T) {
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, newCtx(t, `"password"`, "example.com")))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}
