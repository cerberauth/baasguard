package rtdb_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/rtdb"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.rtdb\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := rtdb.Checks()
	require.NotEmpty(t, checks)
	ids := map[harnessx.CheckID]bool{}
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
		assert.False(t, c.Internal)
		ids[c.ID] = true
	}
	for _, c := range checks {
		for _, dep := range c.DependsOn {
			assert.True(t, ids[dep], "%s depends on unknown %s", c.ID, dep)
		}
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

// An open RTDB must surface read, REST-surface, full-dump and enumeration
// findings as Observations end-to-end.
func TestChecks_OpenRTDBObservations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Everything open; writes accepted too.
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"users":true,"config":true}`))
		}
	}))
	defer srv.Close()

	sc := firebase.NewScanContext(firebase.Target{DatabaseURL: srv.URL}, firebase.Options{})
	summary, err := harnessx.New(harnessx.WithChecks(rtdb.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)

	seen := map[string]bool{}
	for _, o := range summary.Observations {
		seen[string(o.CheckID)] = true
	}
	assert.True(t, seen["firebase.rtdb.root_public_read"])
	assert.True(t, seen["firebase.rtdb.root_public_write"])
	assert.True(t, seen["firebase.rtdb.unauth_rest_endpoint"])
	assert.True(t, seen["firebase.rtdb.no_read_rate_limit"])
	assert.True(t, seen["firebase.rtdb.shallow_enumeration"])
}
