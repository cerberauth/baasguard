package apikeys_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/apikeys"
	serviceaccountkeyexposed "github.com/cerberauth/baasguard/scan/apikeys/service_account_key_exposed"
	unrestrictedapikey "github.com/cerberauth/baasguard/scan/apikeys/unrestricted_api_key"
	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.apikeys\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := apikeys.Checks()
	require.Len(t, checks, 5)
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

func TestUnrestrictedKey_VulnerableWhenNotBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"allProviders":["password"]}`))
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{})
	sc.IdentityHost = srv.URL
	r, err := unrestrictedapikey.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, _ := harnessx.DataAs[checkbase.ProbeResult](r)
	assert.True(t, pr.Vulnerable)
}

func TestUnrestrictedKey_SafeWhenReferrerBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"message":"API_KEY_HTTP_REFERRER_BLOCKED"}}`))
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{APIKey: "k"}, firebase.Options{})
	sc.IdentityHost = srv.URL
	r, err := unrestrictedapikey.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, _ := harnessx.DataAs[checkbase.ProbeResult](r)
	assert.False(t, pr.Vulnerable)
}

func TestServiceAccountKey_CriticalAndBodyWithheld(t *testing.T) {
	const key = `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----SECRET","client_email":"x@y.iam"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/serviceAccountKey.json") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(key))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{HostingURLs: []string{srv.URL}}, firebase.Options{})
	r, err := serviceaccountkeyexposed.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, _ := harnessx.DataAs[checkbase.ProbeResult](r)
	assert.True(t, pr.Vulnerable)
	assert.NotContains(t, pr.Extra, "SECRET")
	assert.NotContains(t, pr.Payload, "SECRET")
}
