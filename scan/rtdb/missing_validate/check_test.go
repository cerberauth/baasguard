package missingvalidate_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	missingvalidate "github.com/cerberauth/baasguard/scan/rtdb/missing_validate"
	rootpublicwrite "github.com/cerberauth/baasguard/scan/rtdb/root_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, aggressive bool) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return firebase.NewScanContext(firebase.Target{DatabaseURL: srv.URL}, firebase.Options{Aggressive: aggressive})
}

func run(t *testing.T, sc *firebase.ScanContext, writeOpen bool) harnessx.Result {
	t.Helper()
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: rootpublicwrite.Check.ID,
		Data:    checkbase.ProbeResult{Vulnerable: writeOpen},
	})
	r, err := missingvalidate.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	return r
}

func TestValidate_VulnerableWhenOddStructureAccepted(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), true)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, true))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestValidate_SkippedWhenWritesClosed(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}), true)
	assert.True(t, run(t, sc, false).Skipped)
}
