package remoteconfig_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/remoteconfig"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.remoteconfig\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := remoteconfig.Checks()
	require.Len(t, checks, 5)
	ids := map[harnessx.CheckID]bool{}
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
		ids[c.ID] = true
	}
	for _, c := range checks {
		for _, dep := range c.DependsOn {
			assert.True(t, ids[dep], "%s depends on unknown %s", c.ID, dep)
		}
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

func TestChecks_OpenRemoteConfigObservations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"entries":{"welcome_msg":"hi","stripe_secret_key":"sk_live_abcdef0123456789"},"state":"UPDATE"}`))
	}))
	defer srv.Close()

	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", APIKey: "k", AppID: "1:2:web:3"}, firebase.Options{})
	sc.RemoteConfigHost = srv.URL
	summary, err := harnessx.New(harnessx.WithChecks(remoteconfig.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)

	seen := map[string]string{}
	for _, o := range summary.Observations {
		seen[string(o.CheckID)] = o.Evidence
	}
	assert.Contains(t, seen, "firebase.remoteconfig.fetch_no_appcheck")
	assert.Contains(t, seen, "firebase.remoteconfig.sensitive_parameters")
	assert.Contains(t, seen, "firebase.remoteconfig.conditional_values_exposed")
	// The secret-shaped key is named, but its value is never emitted.
	for _, o := range summary.Observations {
		assert.NotContains(t, o.Evidence, "sk_live_abcdef0123456789")
		for _, v := range o.Metadata {
			assert.NotContains(t, v, "sk_live_abcdef0123456789")
		}
	}
}
