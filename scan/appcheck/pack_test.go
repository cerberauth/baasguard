package appcheck_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/appcheck"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.appcheck\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := appcheck.Checks()
	require.Len(t, checks, 4)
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

// Firestore and RTDB both answer without App Check, Storage enforces it:
// APPCHECK-001 stays quiet (some service enforces) and APPCHECK-003 reports the
// inconsistency.
func TestChecks_PartialEnforcementObserved(t *testing.T) {
	fs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden) // ordinary denial, not App Check
		_, _ = w.Write([]byte(`{"error":{"status":"PERMISSION_DENIED"}}`))
	}))
	defer fs.Close()
	st := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"message":"App Check token is required."}}`))
	}))
	defer st.Close()

	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", StorageBucket: "b"}, firebase.Options{})
	sc.FirestoreHost = fs.URL
	sc.StorageHost = st.URL

	summary, err := harnessx.New(harnessx.WithChecks(appcheck.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)

	seen := map[string]bool{}
	for _, o := range summary.Observations {
		seen[string(o.CheckID)] = true
	}
	assert.True(t, seen["firebase.appcheck.partial_enforcement_gap"], "partial enforcement must be reported")
	assert.False(t, seen["firebase.appcheck.not_enabled_any"], "rollup should defer to APPCHECK-003 when one service enforces")
}

func TestChecks_NoneEnforcedObserved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"documents":[]}`))
	}))
	defer srv.Close()
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", StorageBucket: "b"}, firebase.Options{})
	sc.FirestoreHost = srv.URL
	sc.StorageHost = srv.URL

	summary, err := harnessx.New(harnessx.WithChecks(appcheck.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, o := range summary.Observations {
		seen[string(o.CheckID)] = true
	}
	assert.True(t, seen["firebase.appcheck.not_enabled_any"])
}
