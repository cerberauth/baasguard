package auth_test

import (
	"regexp"
	"testing"

	"github.com/cerberauth/baasguard/scan/auth"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var packID = regexp.MustCompile(`^firebase\.auth\.[a-z0-9]+(_[a-z0-9]+)*$`)

func TestChecks_FollowPackContract(t *testing.T) {
	checks := auth.Checks()
	require.Len(t, checks, 15)
	ids := map[harnessx.CheckID]bool{}
	for _, c := range checks {
		assert.Regexp(t, packID, string(c.ID))
		assert.False(t, c.Internal)
		ids[c.ID] = true
	}
	for _, c := range checks {
		for _, dep := range c.DependsOn {
			assert.True(t, ids[dep], "%s depends on unknown %s", c.ID, dep)
		}
	}
	require.NoError(t, harnessx.New().Register(checks...))
}
