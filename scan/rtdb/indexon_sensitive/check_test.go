package indexonsensitive_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	indexonsensitive "github.com/cerberauth/baasguard/scan/rtdb/indexon_sensitive"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return firebase.NewScanContext(firebase.Target{DatabaseURL: srv.URL}, firebase.Options{})
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := indexonsensitive.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestIndexOn_VulnerableWhenOrderByReturns200(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("orderBy") != "" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestIndexOn_SafeWhenIndexNotDefined(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Index not defined, add \".indexOn\": ..."}`))
	}))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestIndexOn_SkippedWhenNodeDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	assert.True(t, run(t, sc).Skipped)
}
