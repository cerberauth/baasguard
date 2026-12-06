package secretsinerrors_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	secretsinerrors "github.com/cerberauth/baasguard/scan/functions/secrets_in_errors"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCtx returns a ScanContext pointed at a test server answering body with
// status, and a store seeding the discover check with one open function.
func newCtx(t *testing.T, body string, status int) (*firebase.ScanContext, harnessx.ResultStore) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", Regions: []string{"us-central1"}}, firebase.Options{})
	sc.FunctionsHost = srv.URL
	discovered := harnessx.DataResult([]firebase.DiscoveredFunction{{Region: "us-central1", Name: "api", Gen: firebase.FunctionGen1, URL: srv.URL + "/api", Kind: firebase.FunctionOpen}})
	discovered.CheckID = discover.Check.ID
	return sc, harnessx.NewStaticResultStore(discovered)
}

func run(t *testing.T, sc *firebase.ScanContext, store harnessx.ResultStore) checkbase.ProbeResult {
	t.Helper()
	r, err := secretsinerrors.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestSecrets_VulnerableAndMasked(t *testing.T) {
	sc, store := newCtx(t, `Error: connect postgres://u:p@db:5432/x failed; key AIzaSyA1234567890123456789012345678901234`, 500)
	pr := run(t, sc, store)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "REDACTED")
	assert.NotContains(t, pr.Extra, "AIzaSyA1234567890123456789012345678901234")
}

func TestSecrets_SafeWhenNoSecret(t *testing.T) {
	sc, store := newCtx(t, `{"error":"bad request"}`, 400)
	pr := run(t, sc, store)
	assert.False(t, pr.Vulnerable)
}

func TestSecrets_SkippedWithoutDiscovery(t *testing.T) {
	sc, _ := newCtx(t, `{}`, 400)
	r, err := secretsinerrors.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	assert.True(t, r.Skipped)
}
