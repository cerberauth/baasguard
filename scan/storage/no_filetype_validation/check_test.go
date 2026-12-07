package nofiletypevalidation_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	nofiletypevalidation "github.com/cerberauth/baasguard/scan/storage/no_filetype_validation"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, accept bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && accept {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"__baasguard_canary/x.html"}`))
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{StorageBucket: "b"}, firebase.Options{Aggressive: true})
	sc.StorageHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := nofiletypevalidation.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestFiletype_VulnerableWhenDangerousAccepted(t *testing.T) {
	assert.True(t, run(t, newCtx(t, true)).Vulnerable)
}

func TestFiletype_SafeWhenRejected(t *testing.T) {
	assert.False(t, run(t, newCtx(t, false)).Vulnerable)
}

func TestFiletype_SkippedWhenNotAggressive(t *testing.T) {
	sc := newCtx(t, true)
	sc.Opts.Aggressive = false
	reason := nofiletypevalidation.Check.Skip.Eval(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	assert.NotEmpty(t, reason)
}
