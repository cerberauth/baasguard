package unrestrictedlist_test

import (
	"context"
	"testing"

	"github.com/cerberauth/baasguard/scan/checkbase"
	globalpublicread "github.com/cerberauth/baasguard/scan/firestore/global_public_read"
	unrestrictedlist "github.com/cerberauth/baasguard/scan/firestore/unrestricted_list"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runWith(t *testing.T, read checkbase.ProbeResult, seed bool) checkbase.ProbeResult {
	t.Helper()
	var store harnessx.ResultStore = harnessx.NewStaticResultStore()
	if seed {
		store = harnessx.NewStaticResultStore(harnessx.Result{CheckID: globalpublicread.Check.ID, Data: read})
	}
	r, err := unrestrictedlist.Check.Run(context.Background(), harnessx.Target{}, store)
	require.NoError(t, err)
	pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
	require.True(t, ok)
	return pr
}

func TestList_VulnerableWhenReadOpenOnCollection(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{Vulnerable: true, Payload: "users", Status: 200}, true)
	assert.True(t, pr.Vulnerable)
	assert.Equal(t, "users", pr.Payload)
}

func TestList_NotVulnerableForListCollectionIdsOnly(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{Vulnerable: true, Payload: ":listCollectionIds", Status: 200}, true)
	assert.False(t, pr.Vulnerable)
}

func TestList_NotVulnerableWhenReadClosed(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{Vulnerable: false}, true)
	assert.False(t, pr.Vulnerable)
}

func TestList_NotVulnerableWhenNoReadResult(t *testing.T) {
	pr := runWith(t, checkbase.ProbeResult{}, false)
	assert.False(t, pr.Vulnerable)
}
