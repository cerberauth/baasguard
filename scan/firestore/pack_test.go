package firestore_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/firestore"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.firestore\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := firestore.Checks()
	require.NotEmpty(t, checks)

	ids := map[harnessx.CheckID]bool{}
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
		assert.False(t, c.Internal, "no Firestore check is internal: %s", c.ID)
		ids[c.ID] = true
	}
	for _, c := range checks {
		for _, dep := range c.DependsOn {
			assert.True(t, ids[dep], "%s depends on unknown %s", c.ID, dep)
		}
		// Scores are mapped from the spec's severity labels rather than a
		// full CVSS v4.0 vector, so the pack ships no vector to cross-check;
		// only the score range is an invariant.
		assert.Empty(t, c.CVSSVector, "pack ships no CVSS vector: %s", c.ID)
		assert.GreaterOrEqual(t, c.CVSSScore, 0.0, "%s", c.ID)
		assert.LessOrEqual(t, c.CVSSScore, 10.0, "%s", c.ID)
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

// End-to-end: an open backend must surface the read finding as an Observation.
func TestChecks_ReportVulnerableAsObservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"projects/p/databases/(default)/documents/users/a"}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{})
	sc.FirestoreHost = srv.URL

	summary, err := harnessx.New(harnessx.WithChecks(firestore.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)

	titles := map[string]bool{}
	for _, o := range summary.Observations {
		titles[string(o.CheckID)] = true
	}
	assert.True(t, titles["firebase.firestore.global_public_read"], "open read must be observed")
	assert.True(t, titles["firebase.firestore.unrestricted_list"], "open read implies bulk-listable")
}
