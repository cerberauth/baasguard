package publicreadwrite_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	publicreadwrite "github.com/cerberauth/baasguard/scan/storage/public_read_write"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{StorageBucket: "b.appspot.com"}, firebase.Options{})
	sc.StorageHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := publicreadwrite.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestStorage_VulnerableWhenListable(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "1", r.URL.Query().Get("maxResults"), "must list a single object")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[{"name":"secret.pdf"}]}`))
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, "list", pr.Payload)
}

func TestStorage_VulnerableWhenWritableAndCleansUp(t *testing.T) {
	var mu sync.Mutex
	var sawDelete bool
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusForbidden) // not listable
		case http.MethodPost:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"__baasguard_canary/x.txt","bucket":"b"}`))
		case http.MethodDelete:
			mu.Lock()
			sawDelete = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "cleaned up")
	mu.Lock()
	defer mu.Unlock()
	assert.True(t, sawDelete)
}

func TestStorage_SafeWhenLockedDown(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
