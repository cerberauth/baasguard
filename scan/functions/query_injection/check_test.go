package queryinjection_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	queryinjection "github.com/cerberauth/baasguard/scan/functions/query_injection"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQueryInjectionStaysTentativeWhenTheRepeatIsRateLimited(t *testing.T) {
	var injected atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case !strings.HasSuffix(r.URL.Path, "/api"):
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(string(body), "'"):
			if injected.Add(1) > 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte("SyntaxError: unterminated string"))
		}
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", Regions: []string{"us-central1"}}, firebase.Options{Aggressive: true})
	sc.FunctionsHost = srv.URL

	summary, err := harnessx.New(harnessx.WithChecks(discover.Check, checkbase.WithObservations(queryinjection.Check))).Run(t.Context(), harnessx.Target{Data: sc})

	require.NoError(t, err)
	require.Len(t, summary.Observations, 1)
	assert.Equal(t, harnessx.ConfidenceTentative, summary.Observations[0].Confidence)
	assert.Greater(t, injected.Load(), int32(1), "the request is repeated")
}
