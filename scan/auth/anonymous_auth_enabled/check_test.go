package anonymousauthenabled_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	anonymousauthenabled "github.com/cerberauth/baasguard/scan/auth/anonymous_auth_enabled"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", APIKey: "k"}, firebase.Options{})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := anonymousauthenabled.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestAnon_VulnerableAndCleansUp(t *testing.T) {
	var deleted bool
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "accounts:signUp"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"anon-tok","localId":"u1","refreshToken":"rt"}`))
		case strings.HasSuffix(r.URL.Path, "accounts:delete"):
			deleted = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.True(t, deleted, "the anonymous test account must be deleted")
}

func TestAnon_NotVulnerableWhenDisabled(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"ADMIN_ONLY_OPERATION"}}`))
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
