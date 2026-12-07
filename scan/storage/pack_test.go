package storage_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/storage"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.storage\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := storage.Checks()
	require.Len(t, checks, 10)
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

// An openly listable bucket surfaces public-read, test-mode and download-URL
// findings end-to-end.
func TestChecks_OpenBucketObservations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[{"name":"a.txt","bucket":"b"}]}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sc := firebase.NewScanContext(firebase.Target{StorageBucket: "b.appspot.com"}, firebase.Options{})
	sc.StorageHost = srv.URL
	summary, err := harnessx.New(harnessx.WithChecks(storage.Checks()...)).
		Run(context.Background(), harnessx.Target{Data: sc})
	require.NoError(t, err)

	seen := map[string]bool{}
	for _, o := range summary.Observations {
		seen[string(o.CheckID)] = true
	}
	assert.True(t, seen["firebase.storage.public_read_write"])
	assert.True(t, seen["firebase.storage.test_mode_rules"])
	assert.True(t, seen["firebase.storage.insecure_download_urls"])
}
