package emailverificationnotenforced_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	emailverificationnotenforced "github.com/cerberauth/baasguard/scan/auth/email_verification_not_enforced"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, firestoreAccepts bool) (*firebase.ScanContext, *bool) {
	t.Helper()
	deleted := new(bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "accounts:signUp"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idToken":"unv","localId":"u1"}`))
		case strings.HasSuffix(r.URL.Path, "accounts:delete"):
			*deleted = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost: // firestore create
			if firestoreAccepts {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"name":"projects/p/databases/(default)/documents/__baasguard_canary/d1"}`))
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", APIKey: "k"}, firebase.Options{AllowAccountCreation: true})
	sc.IdentityHost = srv.URL
	sc.FirestoreHost = srv.URL
	return sc, deleted
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := emailverificationnotenforced.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestEmailVerify_VulnerableWhenUnverifiedWrites(t *testing.T) {
	sc, deleted := newCtx(t, true)
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "Firestore")
	assert.True(t, *deleted)
}

func TestEmailVerify_SafeWhenDenied(t *testing.T) {
	sc, _ := newCtx(t, false)
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
