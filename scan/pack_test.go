package scan_test

import (
	"context"
	"github.com/cerberauth/baasguard/findings"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/embed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.[a-z]+\.[a-z0-9]+(_[a-z0-9]+)*$`)

// internalChecks are the pack's plumbing checks: their results feed other
// checks through the ResultStore and are never reported.
var internalChecks = map[harnessx.CheckID]bool{
	"firebase.functions.discover": true,
	"firebase.remoteconfig.fetch": true,
	"firebase.appcheck.probe":     true,
}

func TestChecks_FollowPackContract(t *testing.T) {
	checks := scan.Checks()
	// 12 + 9 + 15 + 10 + 13 + 5 + 5 + 4 + 4 = 77 (74 reportable + 3 internal)
	require.Len(t, checks, 77)

	ids := map[harnessx.CheckID]bool{}
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
		assert.False(t, ids[c.ID], "duplicate check ID %s", c.ID)
		assert.Equal(t, internalChecks[c.ID], c.Internal, "internal flag of %s", c.ID)
		ids[c.ID] = true
	}
	// Every dependency resolves within the pack, and the whole graph
	// registers (no cycles, no unknown deps).
	for _, c := range checks {
		for _, dep := range c.DependsOn {
			assert.True(t, ids[dep], "%s depends on unknown %s", c.ID, dep)
		}
	}
	require.NoError(t, harnessx.New().Register(checks...))
}

func TestReportChecks_EveryCheckReportsAFinding(t *testing.T) {
	checks := scan.ReportChecks()
	require.Len(t, checks, 74)
	reported := map[harnessx.FindingID]bool{}
	for _, c := range checks {
		require.NotEmpty(t, c.Findings, "%s", c.ID)
		for _, f := range c.Findings {
			reported[f.ID] = true
		}
	}
	for _, def := range findings.Catalog.All() {
		assert.True(t, reported[harnessx.FindingID(def.ID)], "finding %s is reported by no check", def.ID)
	}
}

func TestFindings_CatalogIsValid(t *testing.T) {
	require.NoError(t, findings.Catalog.Validate())
	for _, def := range findings.Catalog.All() {
		assert.NoError(t, def.ValidateCVSS(), def.ID)
		assert.NotEmpty(t, def.Link, def.ID)
	}
}

func openRTDB(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"users":true,"config":true}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The pack embeds in a host engine with harnessx/embed, the way vulnapi
// embeds jwtop: a host check discovers resources, the pack context is built
// per resource and each resource gets its own findings.
func TestChecks_EmbedPerResource(t *testing.T) {
	a, b := openRTDB(t), openRTDB(t)

	discover := harnessx.Check{ID: "host.discover", Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{Resources: []harnessx.Resource{{ID: "a", URL: a.URL}, {ID: "b", URL: b.URL}}}, nil
	}}
	pack, err := embed.Select(scan.Checks(), "firebase.rtdb.root_public_read", "firebase.functions.http_no_auth")
	require.NoError(t, err)
	checks, err := embed.Checks(pack, embed.Options{
		Scope:     harnessx.ScopePerResource,
		DependsOn: []harnessx.CheckID{discover.ID},
		Context: func(_ context.Context, _ harnessx.Target, res *harnessx.Resource) (any, error) {
			return scan.NewScanContext(firebase.Target{DatabaseURL: res.URL}, firebase.Options{}), nil
		},
	})
	require.NoError(t, err)

	summary, err := harnessx.New(harnessx.WithChecks(append([]harnessx.Check{discover}, checks...)...)).
		Run(context.Background(), harnessx.Target{})
	require.NoError(t, err)

	for _, r := range summary.Results {
		assert.NoError(t, r.Err, "%s/%s", r.CheckID, r.ResourceID)
		assert.NotEqual(t, harnessx.CheckID("firebase.functions.discover"), r.CheckID, "internal checks stay out of the summary")
	}
	vulnerable := map[string]bool{}
	for _, o := range summary.Observations {
		if o.CheckID == "firebase.rtdb.root_public_read" {
			vulnerable[o.ResourceID] = true
		}
	}
	assert.Equal(t, map[string]bool{"a": true, "b": true}, vulnerable)
}
