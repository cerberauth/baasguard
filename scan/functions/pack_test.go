package functions_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/functions"
	"github.com/cerberauth/baasguard/scan/functions/discover"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.functions\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := functions.Checks()
	require.Len(t, checks, 13)
	ids := map[harnessx.CheckID]bool{}
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
		assert.Equal(t, c.ID == discover.Check.ID, c.Internal, "only discover is internal: %s", c.ID)
		ids[c.ID] = true
	}
	for _, c := range checks {
		for _, dep := range c.DependsOn {
			assert.True(t, ids[dep], "%s depends on unknown %s", c.ID, dep)
		}
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

// An open HTTP function "api" is enumerated, then flagged by FUNC-001 and
// FUNC-004 end-to-end; a CORS-reflecting function is flagged by FUNC-012.
func TestChecks_OpenFunctionObservations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/api") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p", Regions: []string{"us-central1"}}, firebase.Options{})
	sc.FunctionsHost = srv.URL
	summary, err := harnessx.New(harnessx.WithChecks(functions.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)

	seen := map[string]bool{}
	for _, o := range summary.Observations {
		seen[string(o.CheckID)] = true
	}
	assert.True(t, seen["firebase.functions.function_enumeration"], "api must be enumerated")
	assert.True(t, seen["firebase.functions.http_no_auth"], "open api must be flagged")
	assert.True(t, seen["firebase.functions.cors_misconfig"], "reflected origin must be flagged")
}
