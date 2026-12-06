package expiredtestmode_test

import (
	"context"
	"strings"
	"testing"

	"github.com/cerberauth/baasguard/scan/checkbase"
	expiredtestmode "github.com/cerberauth/baasguard/scan/firestore/expired_test_mode"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	globalpublicwrite "github.com/cerberauth/baasguard/scan/firestore/global_public_write"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runWith(t *testing.T, read, write checkbase.ProbeResult) checkbase.ProbeResult {
	t.Helper()
	store := harnessx.NewStaticResultStore(
		harnessx.Result{CheckID: globalpublicread.Check.ID, Data: read},
		harnessx.Result{CheckID: globalpublicwrite.Check.ID, Data: write},
	)
	r, err := expiredtestmode.Check.Run(context.Background(), harnessx.Target{}, store)
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestTestMode_TentativeWhenReadAndWriteOpen(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{Vulnerable: true}, checkbase.ProbeResult{Vulnerable: true})
	assert.True(t, pr.Vulnerable)
	assert.True(t, strings.HasPrefix(pr.Extra, "TENTATIVE:"))
	assert.Contains(t, pr.Extra, "read AND write")
}

func TestTestMode_TentativeWhenOnlyWriteOpen(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{Vulnerable: false}, checkbase.ProbeResult{Vulnerable: true})
	assert.True(t, pr.Vulnerable)
	assert.Contains(t, pr.Extra, "write succeeds")
}

func TestTestMode_NotVulnerableWhenClosed(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{Vulnerable: false}, checkbase.ProbeResult{Vulnerable: false})
	assert.False(t, pr.Vulnerable)
}
