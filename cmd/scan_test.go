package cmd

import (
	"testing"

	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/stretchr/testify/assert"
)

func TestFindingsAtThreshold(t *testing.T) {
	defs := map[harnessx.CheckID]checkdef.CheckDef{
		"critical": {CVSSScore: 9.3},
		"medium":   {CVSSScore: 6.5},
		"info":     {CVSSScore: 0},
	}
	result := func(id harnessx.CheckID, vulnerable bool) harnessx.Result {
		r := harnessx.DataResult(checkbase.ProbeResult{Vulnerable: vulnerable})
		r.CheckID = id
		return r
	}
	summary := harnessx.ScanSummary{Results: []harnessx.Result{
		result("critical", true),
		result("medium", true),
		result("info", true),
		result("critical", false),
		{CheckID: "skipped", Skipped: true},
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
		n, highest := findingsAtThreshold(summary, defs, tt.threshold)
		assert.Equal(t, tt.n, n, "threshold %.1f", tt.threshold)
		assert.InDelta(t, tt.highest, highest, 0.001, "threshold %.1f", tt.threshold)
	}
}
