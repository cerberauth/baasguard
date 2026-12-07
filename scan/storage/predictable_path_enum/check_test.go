package predictablepathenum_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	predictablepathenum "github.com/cerberauth/baasguard/scan/storage/predictable_path_enum"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{StorageBucket: "b"}, firebase.Options{Aggressive: true})
	sc.StorageHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := predictablepathenum.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestEnum_VulnerableWhenObjectFetchable(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "profile.jpg") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"profile.jpg"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
}

func TestEnum_SafeWhenAllDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	assert.False(t, run(t, sc).Vulnerable)
}
