package emailverified_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	emailverified "github.com/cerberauth/baasguard/scan/firestore/email_verified"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, allow bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", APIKey: "k"}, firebase.Options{AllowAccountCreation: allow})
	sc.FirestoreHost = srv.URL
	sc.IdentityHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext, writeOpen bool) harnessx.Result {
	t.Helper()
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: globalpublicwrite.Check.ID,
		Data:    checkbase.ProbeResult{Vulnerable: writeOpen},
	})
	r, err := emailverified.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	return r
}

func TestEmailVerified_VulnerableWhenUnverifiedWrites(t *testing.T) {
	var signedUp, deletedAccount bool
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "accounts:signUp"):
			signedUp = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"unverified-tok","localId":"uid1","refreshToken":"rt"}`))
		case strings.HasSuffix(r.URL.Path, "accounts:delete"):
			deletedAccount = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost: // firestore create
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"projects/p/databases/(default)/documents/__baasguard_canary/d1"}`))
		case r.Method == http.MethodDelete: // firestore cleanup
			w.WriteHeader(http.StatusOK)
		}
	}), true)

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.True(t, signedUp)
	assert.True(t, deletedAccount, "the test account must be deleted afterward")
}

func TestEmailVerified_SafeWhenWriteDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "accounts:signUp"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"unverified-tok","localId":"uid1"}`))
		case strings.HasSuffix(r.URL.Path, "accounts:delete"):
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}), true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestEmailVerified_SkippedWithoutPermission(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}), false)
	reason := emailverified.Check.Skip.Eval(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	assert.NotEmpty(t, reason)
}
