package hosting_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/baasguard/scan/hosting"
	missingsecurityheaders "github.com/cerberauth/baasguard/scan/hosting/missing_security_headers"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.hosting\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := hosting.Checks()
	require.Len(t, checks, 4)
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

func TestHeaders_VulnerableWhenMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK) // no security headers at all
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{HostingURLs: []string{srv.URL}}, firebase.Options{})
	r, err := missingsecurityheaders.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, _ := harnessx.DataAs[checkbase.ProbeResult](r)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "Content-Security-Policy")
}

func TestHeaders_SafeWhenAllPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{HostingURLs: []string{srv.URL}}, firebase.Options{})
	r, err := missingsecurityheaders.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, _ := harnessx.DataAs[checkbase.ProbeResult](r)
	assert.False(t, pr.Vulnerable)
}
