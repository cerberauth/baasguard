package pathtraversal_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	pathtraversal "github.com/cerberauth/baasguard/scan/firestore/path_traversal"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wordlist[0]="users", wordlist[1]="user" by default; source=users, dest=user.

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{Aggressive: true})
	sc.FirestoreHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	r, err := pathtraversal.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestTraversal_VulnerableWhenEncodedPathBypasses(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Direct list of dest "user" is denied; a GET carrying the encoded
		// traversal escapes into it.
		if r.Method == http.MethodGet && strings.Contains(r.RequestURI, "%2e%2e") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"n"}]}`))
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.RequestURI, "..%2f") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"n"}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden) // control + dest denied
	}))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestTraversal_SkippedWhenDestDirectlyReadable(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"documents":[]}`))
	}))
	assert.True(t, run(t, sc).Skipped)
}

func TestTraversal_SafeWhenTraversalDenied(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}
