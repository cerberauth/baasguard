package typeconfusion_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	typeconfusion "github.com/cerberauth/baasguard/scan/firestore/type_confusion"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, aggressive bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{Aggressive: aggressive})
	sc.FirestoreHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext, writeOpen bool) harnessx.Result {
	t.Helper()
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: globalpublicwrite.Check.ID,
		Data:    checkbase.ProbeResult{Vulnerable: writeOpen},
	})
	r, err := typeconfusion.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	return r
}

func TestTypeConfusion_VulnerableWhenOddWriteAccepted(t *testing.T) {
	var deletes int
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"projects/p/databases/(default)/documents/__baasguard_canary/d1"}`))
		case http.MethodDelete:
			deletes++
			w.WriteHeader(http.StatusOK)
		}
	}), true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, 1, deletes)
}

func TestTypeConfusion_SkippedWhenWriteGloballyOpen(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), true)
	assert.True(t, run(t, sc, true).Skipped)
}

func TestTypeConfusion_SkippedWhenNotAggressive(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false)
	reason := typeconfusion.Check.Skip.Eval(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	assert.NotEmpty(t, reason)
}
