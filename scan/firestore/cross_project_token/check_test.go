package crossprojecttoken_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	crossprojecttoken "github.com/cerberauth/baasguard/scan/firestore/cross_project_token"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler, opts firebase.Options) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, opts)
	sc.FirestoreHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext, readVuln bool) harnessx.Result {
	t.Helper()
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: globalpublicread.Check.ID,
		Data:    checkbase.ProbeResult{Vulnerable: readVuln},
	})
	r, err := crossprojecttoken.Check.Run(context.Background(), harnessx.Target{Data: sc}, store)
	require.NoError(t, err)
	return r
}

func TestCrossProject_ForeignTokenAccepted(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer foreign-tok" && strings.Contains(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"n"}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}), firebase.Options{ForeignToken: "foreign-tok"})

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
}

func TestCrossProject_ForeignTokenRejected(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}), firebase.Options{ForeignToken: "foreign-tok"})

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.False(t, pr.Vulnerable)
}

func TestCrossProject_SkippedWhenUnauthReadAlreadyOpen(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), firebase.Options{ForeignToken: "foreign-tok"})

	r := run(t, sc, true) // FS-001 vulnerable
	assert.True(t, r.Skipped)
}

func TestCrossProject_AnyAuthenticatedReadViaIdentity(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer id-tok" && strings.Contains(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"n"}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}), firebase.Options{})
	sc.Identities = []firebase.Identity{{Name: "anon", IDToken: "id-tok", Anonymous: true}}

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](run(t, sc, false))
	require.True(t, ok)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "ownership")
}
