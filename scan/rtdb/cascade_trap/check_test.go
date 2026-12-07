package cascadetrap_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	cascadetrap "github.com/cerberauth/baasguard/scan/rtdb/cascade_trap"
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

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := cascadetrap.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestCascade_VulnerableWhenDeepChildReadable(t *testing.T) {
	// Every level returns keys, so BaaSGuard can descend two levels.
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depth := strings.Count(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".json"), "/")
		w.WriteHeader(http.StatusOK)
		if depth < 3 {
			_, _ = w.Write([]byte(`{"child":true}`))
		} else {
			_, _ = w.Write([]byte(`"leaf"`))
		}
	}), firebase.Identity{Name: "userA", IDToken: "tok", LocalID: "uidA"})

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestCascade_SafeWhenChildOverrides(t *testing.T) {
	// Root readable, first child denied: a child rule overrides.
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"users":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}), firebase.Identity{Name: "userA", IDToken: "tok", LocalID: "uidA"})

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestCascade_SkippedWithoutIdentity(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	reason := cascadetrap.Check.Skip.Eval(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	assert.NotEmpty(t, reason)
}
