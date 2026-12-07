package toctourace_test

import (
	"context"
	"testing"

	"github.com/cerberauth/baasguard/scan/checkbase"
	toctourace "github.com/cerberauth/baasguard/scan/firestore/toctou_race"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTOCTOU_EmitsManualReviewInfoNeverVulnerable(t *testing.T) {
	r, err := toctourace.Check.Run(context.Background(), harnessx.Target{}, harnessx.NewStaticResultStore())
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	assert.False(t, pr.Vulnerable, "FS-010 never actively tests; must not report vulnerable")
	assert.Contains(t, pr.Extra, "MANUAL REVIEW")
}
