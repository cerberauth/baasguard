package nocorsrestriction_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	nocorsrestriction "github.com/cerberauth/baasguard/scan/storage/no_cors_restriction"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, acao string) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if acao != "" {
			if acao == "echo" {
				w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			} else {
				w.Header().Set("Access-Control-Allow-Origin", acao)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{StorageBucket: "b"}, firebase.Options{})
	sc.StorageHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := nocorsrestriction.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestCORS_VulnerableOnWildcard(t *testing.T) {
	assert.True(t, run(t, newCtx(t, "*")).Vulnerable)
}

func TestCORS_VulnerableOnReflectedOrigin(t *testing.T) {
	assert.True(t, run(t, newCtx(t, "echo")).Vulnerable)
}

func TestCORS_SafeWhenRestricted(t *testing.T) {
	assert.False(t, run(t, newCtx(t, "https://app.example.com")).Vulnerable)
}

func TestCORS_SafeWhenNoHeader(t *testing.T) {
	assert.False(t, run(t, newCtx(t, "")).Vulnerable)
}
