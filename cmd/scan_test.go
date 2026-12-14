package cmd

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
)

func TestFindingsAtThreshold(t *testing.T) {
	checks := []harnessx.Check{
		{ID: "critical", Findings: []harnessx.Finding{{ID: "critical", CVSSScore: 9.3}}},
		{ID: "medium", Findings: []harnessx.Finding{{ID: "medium", CVSSScore: 6.5}}},
		{ID: "info", Findings: []harnessx.Finding{{ID: "info"}}},
	}
	result := func(id harnessx.FindingID, status harnessx.FindingStatus) harnessx.Result {
		return harnessx.Result{Findings: []harnessx.FindingResult{{FindingID: id, Status: status}}}
	}
	summary := harnessx.ScanSummary{Results: []harnessx.Result{
		result("critical", harnessx.FindingFound),
		result("medium", harnessx.FindingFound),
		result("info", harnessx.FindingFound),
		result("critical", harnessx.FindingClean),
		result("medium", harnessx.FindingNotTested),
	}}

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
		n, highest := findingsAtThreshold(summary, checks, tt.threshold)
		assert.Equal(t, tt.n, n, "threshold %.1f", tt.threshold)
		assert.InDelta(t, tt.highest, highest, 0.001, "threshold %.1f", tt.threshold)
	}
}
