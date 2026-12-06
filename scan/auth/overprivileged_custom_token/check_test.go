package overprivilegedcustomtoken_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	overprivilegedcustomtoken "github.com/cerberauth/baasguard/scan/auth/overprivileged_custom_token"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func jwtWith(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func newCtx(t *testing.T, idToken string) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"idToken":"` + idToken + `","localId":"u"}`))
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{CustomToken: "ct"})
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := overprivilegedcustomtoken.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestCustomToken_VulnerableWithAdminClaim(t *testing.T) {
	sc := newCtx(t, jwtWith(`{"admin":true,"user_id":"u"}`))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Payload, "admin")
}

func TestCustomToken_SafeWithPlainClaims(t *testing.T) {
	sc := newCtx(t, jwtWith(`{"user_id":"u","email":"a@b"}`))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestCustomToken_SkippedWithoutToken(t *testing.T) {
	sc := newCtx(t, jwtWith(`{"admin":true}`))
	sc.Opts.CustomToken = ""
	r := run(t, sc)
	assert.True(t, r.Skipped)
}
