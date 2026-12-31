package cmd

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/stretchr/testify/assert"
)

func TestFindingsAtThreshold(t *testing.T) {
	checks := []harnessx.Check{
		{ID: "critical", Findings: []harnessx.Finding{{ID: "critical", CVSSScore: 9.3}}},
		{ID: "medium", Findings: []harnessx.Finding{{ID: "medium", CVSSScore: 6.5}}},
		{ID: "info", Findings: []harnessx.Finding{{ID: "info"}}},
	}
	result := func(id harnessx.FindingID, status harnessx.FindingStatus) harnessx.Result {
		return harnessx.Result{CheckID: harnessx.CheckID(id), Findings: []harnessx.FindingResult{{FindingID: id, Status: status}}}
	}
	summary := harnessx.ScanSummary{Results: []harnessx.Result{
		result("critical", harnessx.FindingFound),
		result("medium", harnessx.FindingFound),
		result("info", harnessx.FindingFound),
		result("critical", harnessx.FindingClean),
		result("medium", harnessx.FindingNotTested),
	}}

	for _, r := range summary.Results {
		if r.Findings[0].Status == harnessx.FindingFound {
			confidence := harnessx.ConfidenceFirm
			if r.CheckID == "medium" {
				confidence = harnessx.ConfidenceTentative
			}
			summary.Observations = append(summary.Observations, harnessx.Observation{CheckID: r.CheckID, FindingID: r.Findings[0].FindingID, Confidence: confidence})
		}
	}
	n, _ := findingsAtThreshold(summary, checks, 1, reportx.ConfidenceFirm)
	assert.Equal(t, 1, n, "the tentative finding does not count")

	tests := []struct {
		threshold float64
		n         int
		highest   float64
	}{
		{threshold: 1, n: 2, highest: 9.3},
		{threshold: 7, n: 1, highest: 9.3},
		{threshold: 9.5, n: 0, highest: 0},
		{threshold: 0, n: 2, highest: 9.3},
	}
	for _, tt := range tests {
		n, highest := findingsAtThreshold(summary, checks, tt.threshold, "")
		assert.Equal(t, tt.n, n, "threshold %.1f", tt.threshold)
		assert.InDelta(t, tt.highest, highest, 0.001, "threshold %.1f", tt.threshold)
	}
}
