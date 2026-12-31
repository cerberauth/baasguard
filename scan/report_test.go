package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/format"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// End-to-end: run the whole pack against an open Firestore and confirm the
// reportx reporter builds and delivers a report carrying the findings.
func TestFullScan_DeliversReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Firestore wide open; everything else denied/absent.
		if strings.Contains(r.URL.Path, "/documents/") && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[{"name":"projects/p/databases/(default)/documents/users/a","fields":{"email":{"stringValue":"x"}}}]}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	sc := firebase.NewScanContext(firebase.Target{ProjectID: "p"}, firebase.Options{})
	sc.FirestoreHost = srv.URL

	var buf bytes.Buffer
	reporter := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:        "baasguard",
		Title:           "Firebase Security Scan",
		Checks:          scan.ReportChecks(),
		ShowAllFindings: true,
		Sinks:           []reportx.Sink{{Formatter: format.NewJSONFormatter(), Writer: &buf}},
	})

	engine := harnessx.New(harnessx.WithReporters(reporter))
	require.NoError(t, engine.Register(scan.Checks()...))
	_, err := engine.Run(context.Background(), harnessx.Target{URL: "firebase:p", Data: sc})
	require.NoError(t, err)

	// The delivered JSON must be well-formed and mention the open-read finding.
	out := buf.Bytes()
	require.NotEmpty(t, out, "a report must be delivered")
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report), "report must be valid JSON")
	// Findings key on the human-readable name and carry the finding ID.
	assert.Contains(t, string(out), "Firestore Global Public Read")
	assert.Contains(t, string(out), "firestore-global-public-read")

	// Each vulnerable check is reported exactly once.
	var parsed struct {
		Findings []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(out, &parsed))
	seen := map[string]int{}
	for _, f := range parsed.Findings {
		seen[f.ID]++
	}
	for id, n := range seen {
		assert.Equal(t, 1, n, "finding %q reported %d times", id, n)
	}
}
