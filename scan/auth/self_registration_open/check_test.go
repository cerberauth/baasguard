package selfregistrationopen_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	selfregistrationopen "github.com/cerberauth/baasguard/scan/auth/self_registration_open"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, closedSignup bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "accounts:signUp") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"t","localId":"u"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{AllowAccountCreation: true, ClosedSignup: closedSignup})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := selfregistrationopen.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestSignup_VulnerableWhenClosedSignupMarked(t *testing.T) {
	pr := run(t, newCtx(t, true))
	assert.True(t, pr.Vulnerable)
}

func TestSignup_InfoWhenOpenAndNotMarked(t *testing.T) {
	pr := run(t, newCtx(t, false))
	assert.False(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "signup is enabled")
}
