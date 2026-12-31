package checkbase_test

import (
	"testing"

	"github.com/cerberauth/baasguard/scan/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProven(t *testing.T) {
	decisive := &harnessx.Exchange{URL: "https://example.com/a"}
	baseline := &harnessx.Exchange{URL: "https://example.com/b"}

	pr, ok := harnessx.DataAs[checkbase.ProbeResult](checkbase.Proven(checkbase.Vulnerable(200, "p", ""), decisive, baseline))

	require.True(t, ok)
	assert.Same(t, decisive, pr.Exchange)
	assert.Same(t, baseline, pr.Baseline)
	clean, _ := harnessx.DataAs[checkbase.ProbeResult](checkbase.Proven(checkbase.NotVulnerable(403, ""), decisive))
	assert.Nil(t, clean.Exchange)
}
