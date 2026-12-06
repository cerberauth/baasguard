package wildcardoverbroad_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rootpublicread "github.com/cerberauth/baasguard/scan/rtdb/root_public_read"
	wildcardoverbroad "github.com/cerberauth/baasguard/scan/rtdb/wildcard_overbroad"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, ids ...firebase.Identity) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{DatabaseURL: srv.URL}, firebase.Options{})
	sc.Identities = ids
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext, rootOpen bool) harnessx.Result {
	t.Helper()
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: rootpublicread.Check.ID,
		Data:    checkbase.ProbeResult{Vulnerable: rootOpen},
	})
	r, err := wildcardoverbroad.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	return r
}

func TestWildcard_VulnerableReadingSiblingUID(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/users/") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"secret":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}), firebase.Identity{Name: "userA", IDToken: "tok", LocalID: "uidA"})

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestWildcard_SkippedWhenRootWorldReadable(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), firebase.Identity{Name: "userA", IDToken: "tok", LocalID: "uidA"})
	assert.True(t, run(t, sc, true).Skipped)
}

func TestWildcard_SafeWhenSiblingsDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}), firebase.Identity{Name: "userA", IDToken: "tok", LocalID: "uidA"})
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}
