package fieldexposure_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan/checkbase"
	fieldexposure "github.com/cerberauth/baasguard/scan/firestore/field_exposure"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCtx(t *testing.T, h http.Handler) *firebase.ScanContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{})
	sc.FirestoreHost = srv.URL
	return sc
}

func run(t *testing.T, sc *firebase.ScanContext) checkbase.ProbeResult {
	t.Helper()
	r, err := fieldexposure.Check.Run(context.Background(), harnessx.Target{Data: sc}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestFieldExposure_FlagsSensitiveKeys(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"n","fields":{"displayName":{"stringValue":"a"},"email":{"stringValue":"x@y"},"isAdmin":{"booleanValue":false}}}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	pr := run(t, sc)
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Payload, "email")
	assert.Contains(t, pr.Payload, "isAdmin")
	assert.NotContains(t, pr.Payload, "displayName", "non-sensitive keys are not reported")
}

func TestFieldExposure_SafeWhenOnlyBenignFields(t *testing.T) {
	sc := newCtx(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/documents/users") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"n","fields":{"displayName":{"stringValue":"a"},"color":{"stringValue":"blue"}}}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	pr := run(t, sc)
	assert.False(t, pr.Vulnerable)
}
