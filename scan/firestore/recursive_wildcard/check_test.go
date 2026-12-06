package recursivewildcard_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	recursivewildcard "github.com/cerberauth/baasguard/scan/firestore/recursive_wildcard"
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

func run(t *testing.T, sc *firebase.ScanContext, parent string) harnessx.Result {
	t.Helper()
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: globalpublicread.Check.ID,
		Data:    checkbase.ProbeResult{Vulnerable: parent != "", Payload: parent},
	})
	r, err := recursivewildcard.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	return r
}

func TestWildcard_VulnerableWhenNestedReadable(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/documents/users"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"projects/p/databases/(default)/documents/users/abc"}]}`))
		case strings.Contains(path, "/documents/users/abc/"):
			// nested sub-collection readable
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"x"}]}`))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, "users"))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Payload, "users/abc/")
}

func TestWildcard_SafeWhenNestedDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"projects/p/databases/(default)/documents/users/abc"}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, "users"))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestWildcard_SkippedWhenNoOpenParent(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	r := run(t, sc, "")
	assert.True(t, r.Skipped)
}
