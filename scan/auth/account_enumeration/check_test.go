package accountenumeration_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	accountenumeration "github.com/cerberauth/baasguard/scan/auth/account_enumeration"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := accountenumeration.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestEnum_VulnerableWhenEmailNotFound(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "signInWithPassword") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"EMAIL_NOT_FOUND"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, "EMAIL_NOT_FOUND", pr.Payload)
}

func TestEnum_SafeWithEnumerationProtection(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "signInWithPassword") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"INVALID_LOGIN_CREDENTIALS"}}`))
			return
		}
		// createAuthUri returns nothing distinguishing
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
