package globalpublicwrite_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) (*firebase.ScanContext, func()) {
	t.Helper()
	srv := httptest.NewServer(h)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{})
	sc.FirestoreHost = srv.URL
	return sc, srv.Close
}

func run(t *testing.T, sc *firebase.ScanContext) harnessx.Result {
	t.Helper()
	target := harnessx.Target{Data: sc}
	r, err := globalpublicwrite.Check.Run(context.Background(), target, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	return r
}

func TestWrite_VulnerableAndCleansUp(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	const docName = "projects/p/databases/(default)/documents/__baasguard_canary/doc123"

	sc, closeFn := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"` + docName + `","fields":{"marker":{"stringValue":"x do-not-use"}}}`))
		case http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer closeFn()

	result := run(t, sc)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](result)
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "canary cleaned up")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{http.MethodPost, http.MethodDelete}, methods, "write then cleanup delete must both fire")

	canaries := sc.Canaries()
	require.Len(t, canaries, 1)
	assert.True(t, canaries[0].Deleted)
}

func TestWrite_NotVulnerableWhenDenied(t *testing.T) {
	var deletes int
	sc, closeFn := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes++
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer closeFn()

	result := run(t, sc)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](result)
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
	assert.Equal(t, http.StatusForbidden, pr.Status)
	assert.Zero(t, deletes, "no cleanup when nothing was created")
}

func TestWrite_CanaryMarkerIsBenign(t *testing.T) {
	var body string
	sc, closeFn := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			buf := make([]byte, r.ContentLength)
			_, _ = r.Body.Read(buf)
			body = string(buf)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer closeFn()

	run(t, sc)
	assert.True(t, strings.Contains(body, "do-not-use"), "canary marker must be self-describing: %s", body)
}
