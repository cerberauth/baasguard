package scan_test

import (
	"testing"

	"github.com/cerberauth/baasguard/scan"
)

func TestEveryCheckReportingFindingsHasAConfidence(t *testing.T) {
	for _, c := range scan.Checks() {
		if !c.Internal && len(c.Findings) > 0 && c.Confidence == "" {
			t.Errorf("%s has no default confidence", c.ID)
		}
	}
}
