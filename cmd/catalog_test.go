package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalogCommand(t *testing.T) {
	cmd := newCatalogCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"checks", "--json"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), `"findings"`)
}
