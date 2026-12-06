package sessionnotinvalidated_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	sessionnotinvalidated "github.com/cerberauth/baasguard/scan/auth/session_not_invalidated"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, refreshOK bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{Aggressive: true})
	sc.IdentityHost = srv.URL
	sc.SecureTokenHost = srv.URL
	sc.Identities = []firebase.Identity{{Name: "ctl", Email: "ctl@example.com", Password: "orig-pw"}}
	return sc
}

func handler(refreshOK bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "signInWithPassword"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"t1","refreshToken":"rt1","localId":"u1"}`))
		case strings.HasSuffix(r.URL.Path, "accounts:update"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"t2"}`))
		case strings.HasSuffix(r.URL.Path, "/v1/token"):
			if refreshOK {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id_token":"new","access_token":"a"}`))
			} else {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"TOKEN_EXPIRED"}}`))
			}
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	})
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := sessionnotinvalidated.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestSession_VulnerableWhenOldRefreshSurvives(t *testing.T) {
	sc := newCtx(t, handler(true), true)
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
}

func TestSession_SafeWhenOldRefreshRejected(t *testing.T) {
	sc := newCtx(t, handler(false), false)
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}

func TestSession_SkippedWithoutControlledIdentity(t *testing.T) {
	sc := newCtx(t, handler(true), true)
	sc.Identities = nil
	r, err := sessionnotinvalidated.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	assert.True(t, r.Skipped)
}
