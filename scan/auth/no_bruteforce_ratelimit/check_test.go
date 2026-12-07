package nobruteforceratelimit_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	nobruteforceratelimit "github.com/cerberauth/baasguard/scan/auth/no_bruteforce_ratelimit"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, withEmail bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{Aggressive: true})
	sc.IdentityHost = srv.URL
	if withEmail {
		sc.Identities = []firebase.Identity{{Name: "t", Email: "t@example.com"}}
	}
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := nobruteforceratelimit.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestBrute_VulnerableAndStopsAtFive(t *testing.T) {
	var attempts int32
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"INVALID_LOGIN_CREDENTIALS"}}`))
	}), true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.LessOrEqual(t, int(atomic.LoadInt32(&attempts)), 5, "must cap at 5 attempts")
}

func TestBrute_SafeWhenThrottled(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"TOO_MANY_ATTEMPTS_TRY_LATER"}}`))
	}), true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestBrute_SkippedWithoutEmail(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}), false)
	assert.True(t, run(t, sc).Skipped)
}
