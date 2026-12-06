package crossuseroverwrite_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	crossuseroverwrite "github.com/cerberauth/baasguard/scan/firestore/cross_user_overwrite"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, identities ...firebase.Identity) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{})
	sc.FirestoreHost = srv.URL
	sc.Identities = identities
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := crossuseroverwrite.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func bearer(r *http.Request) string { return r.Header.Get("Authorization") }

func TestOverwrite_VulnerableWhenBCanWriteAsDoc(t *testing.T) {
	var deletes int
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPatch:
			w.WriteHeader(http.StatusOK) // both A and B accepted
		case http.MethodDelete:
			deletes++
			w.WriteHeader(http.StatusOK)
		}
	}),
		firebase.Identity{Name: "userA", IDToken: "tokA", LocalID: "uidA"},
		firebase.Identity{Name: "userB", IDToken: "tokB", LocalID: "uidB"},
	)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, 1, deletes, "A's canary must be cleaned up")
}

func TestOverwrite_SafeWhenBDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPatch:
			if bearer(r) == "Bearer tokA" {
				w.WriteHeader(http.StatusOK) // A owns it
			} else {
				w.WriteHeader(http.StatusForbidden) // B denied
			}
		case http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		}
	}),
		firebase.Identity{Name: "userA", IDToken: "tokA", LocalID: "uidA"},
		firebase.Identity{Name: "userB", IDToken: "tokB", LocalID: "uidB"},
	)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestOverwrite_InconclusiveWhenACannotSetup(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // even A can't write
	}),
		firebase.Identity{Name: "userA", IDToken: "tokA", LocalID: "uidA"},
		firebase.Identity{Name: "userB", IDToken: "tokB", LocalID: "uidB"},
	)
	r := run(t, sc)
	assert.True(t, r.Skipped)
}
