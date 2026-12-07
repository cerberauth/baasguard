package callablenoauth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	callablenoauth "github.com/cerberauth/baasguard/scan/functions/callable_no_auth"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", Regions: []string{"us-central1"}}, firebase.Options{})
	sc.FunctionsHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := callablenoauth.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestCallable_VulnerableWhenResultReturned(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/api") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{"data":"ok"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, "api", pr.Payload)
}

func TestCallable_SafeWhenUnauthenticatedError(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"status":"UNAUTHENTICATED","message":"required"}}`))
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
