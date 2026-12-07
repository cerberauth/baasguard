package globalpublicread_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{})
	sc.FirestoreHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := globalpublicread.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestRead_VulnerableWhenCollectionOpen(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first wordlist collection is "users".
		if strings.Contains(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"projects/p/databases/(default)/documents/users/a","fields":{"email":{"stringValue":"x"}}}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, "users", pr.Payload)
	assert.Equal(t, http.StatusOK, pr.Status)
}

func TestRead_NotVulnerableWhenAllDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":listCollectionIds") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}

func TestRead_NotVulnerableWhenAbsent(t *testing.T) {
	// 404 on every collection (none exist) must not read as vulnerable.
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}

func TestRead_VulnerableViaListCollectionIds(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":listCollectionIds") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"collectionIds":["secrets","users"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound) // collections unknown by name
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, ":listCollectionIds", pr.Payload)
}
