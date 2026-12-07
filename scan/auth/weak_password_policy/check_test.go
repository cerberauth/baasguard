package weakpasswordpolicy_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	weakpasswordpolicy "github.com/cerberauth/baasguard/scan/auth/weak_password_policy"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{AllowAccountCreation: true})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := weakpasswordpolicy.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestWeakPw_VulnerableWhenAccepted(t *testing.T) {
	var deleted bool
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "accounts:signUp"):
			body, _ := io.ReadAll(r.Body)
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"t","localId":"u"}`))
		case strings.HasSuffix(r.URL.Path, "accounts:delete"):
			deleted = true
			w.WriteHeader(http.StatusOK)
		}
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, []string{"123456", "password", "aaaaaa"}, pr.Payload)
	assert.True(t, deleted, "accepted weak-password account must be deleted")
}

func TestWeakPw_SafeWhenRejected(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"WEAK_PASSWORD : Password should be at least 6 characters"}}`))
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
