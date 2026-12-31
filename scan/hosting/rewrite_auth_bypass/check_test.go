package rewriteauthbypass_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	rewriteauthbypass "github.com/cerberauth/baasguard/scan/hosting/rewrite_auth_bypass"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRewriteAuthBypassStaysTentativeWhenTheRepeatIsRateLimited(t *testing.T) {
	var served atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/admin":
			w.WriteHeader(http.StatusNotFound)
		case served.Add(1) > 1:
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{HostingURLs: []string{srv.URL}}, firebase.Options{})

	summary, err := harnessx.New(harnessx.WithChecks(checkbase.WithObservations(rewriteauthbypass.Check))).Run(t.Context(), harnessx.Target{Data: sc})

	require.NoError(t, err)
	require.Len(t, summary.Observations, 1)
	assert.Equal(t, harnessx.ConfidenceTentative, summary.Observations[0].Confidence)
	assert.Greater(t, served.Load(), int32(1), "the request is repeated")
}
