package rootpublicread_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicread "github.com/cerberauth/baasguard/scan/rtdb/root_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{DatabaseURL: srv.URL}, firebase.Options{})
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := rootpublicread.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestRead_VulnerableWhenRootReadable(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "true", r.URL.Query().Get("shallow"), "must read shallow, not bulk")
		assert.Empty(t, r.URL.Query().Get("auth"), "must probe unauthenticated")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"users":true,"config":true}`))
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "2 top-level key")
}

func TestRead_VulnerableButEmptyWhenNull(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`null`))
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "empty")
}

func TestRead_SafeWhenDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"Permission denied"}`))
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
