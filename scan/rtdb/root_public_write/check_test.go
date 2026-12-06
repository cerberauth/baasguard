package rootpublicwrite_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicwrite "github.com/cerberauth/baasguard/scan/rtdb/root_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return firebase.NewScanContext(firebase.Target{DatabaseURL: srv.URL}, firebase.Options{})
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := rootpublicwrite.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestWrite_VulnerableAndCleansUp_NeverTouchesRoot(t *testing.T) {
	var mu sync.Mutex
	var methods, paths []string
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "cleaned up")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{http.MethodPut, http.MethodDelete}, methods)
	for _, p := range paths {
		assert.True(t, strings.Contains(p, "__baasguard_canary"), "only the canary node is touched: %s", p)
		assert.NotEqual(t, "/.json", p, "must never PUT/DELETE the root")
	}
}

func TestWrite_SafeWhenDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
