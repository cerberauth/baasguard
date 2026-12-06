package scan_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With a single backend configured, every check either targets that backend
// or skips: none errors on, or sends a request for, a backend it lacks.
func TestChecks_SkipUnconfiguredBackends(t *testing.T) {
	var mu sync.Mutex
	var bad []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.String()
		mu.Lock()
		switch {
		case strings.Contains(u, "/projects//"), strings.Contains(u, "/b//o"):
			bad = append(bad, r.Method+" "+u)
		case strings.HasPrefix(r.URL.Path, "/v1/accounts:") && r.URL.Query().Get("key") == "":
			bad = append(bad, r.Method+" "+u)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	targets := map[string]firebase.Target{
		"project-id":     {ProjectID: "p"},
		"database-url":   {DatabaseURL: srv.URL},
		"storage-bucket": {StorageBucket: "b.appspot.com"},
		"api-key":        {APIKey: "k"},
		"hosting-url":    {HostingURLs: []string{srv.URL}},
	}
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			sc := scan.NewScanContext(target, firebase.Options{Aggressive: true, AllowAccountCreation: true})
			sc.FirestoreHost, sc.StorageHost, sc.IdentityHost = srv.URL, srv.URL, srv.URL
			sc.SecureTokenHost, sc.RemoteConfigHost, sc.FunctionsHost = srv.URL, srv.URL, srv.URL
			sc.Identities = []firebase.Identity{
				{Name: "a", IDToken: "a.b.c", LocalID: "a", Email: "a@example.com", Password: "pw"},
				{Name: "b", IDToken: "a.b.c", LocalID: "b"},
			}

			summary, err := harnessx.New(harnessx.WithChecks(scan.BuildChecks()...)).Run(context.Background(), harnessx.Target{Data: sc})
			require.NoError(t, err)
			for _, r := range summary.Results {
				assert.NoError(t, r.Err, "%s", r.CheckID)
			}
		})
	}
	assert.Empty(t, bad, "requests for an unconfigured backend")
}
