package missingownership_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	missingownership "github.com/cerberauth/baasguard/scan/storage/missing_ownership"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, ids ...firebase.Identity) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{StorageBucket: "b"}, firebase.Options{})
	sc.StorageHost = srv.URL
	sc.Identities = ids
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := missingownership.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestOwnership_VulnerableWhenBOverwrites(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"users/uidA/__baasguard_canary.txt"}`))
	}),
		firebase.Identity{Name: "A", IDToken: "tokA", LocalID: "uidA"},
		firebase.Identity{Name: "B", IDToken: "tokB", LocalID: "uidB"},
	)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestOwnership_SafeWhenBDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer tokA" || r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"users/uidA/__baasguard_canary.txt"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}),
		firebase.Identity{Name: "A", IDToken: "tokA", LocalID: "uidA"},
		firebase.Identity{Name: "B", IDToken: "tokB", LocalID: "uidB"},
	)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}
