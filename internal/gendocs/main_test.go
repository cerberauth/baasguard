package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/baasguard/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTranslations_CoverEveryCheck(t *testing.T) {
	reportable := map[string]bool{}
	for id := range scan.CheckDefs() {
		reportable[string(id)] = true
		tr, ok := fr[string(id)]
		if assert.True(t, ok, "no French translation for %s", id) {
			assert.NotEmpty(t, tr.name, "%s", id)
			assert.NotEmpty(t, tr.description, "%s", id)
		}
	}
	for id := range fr {
		assert.True(t, reportable[id], "French translation for unknown check %s", id)
	}
}

// The committed vulnerability pages must match what the generator produces:
// run `go run ./internal/gendocs` after changing a check's metadata.
func TestDocs_UpToDate(t *testing.T) {
	tmp := t.TempDir()
	_, err := generate(tmp)
	require.NoError(t, err)

	repo := filepath.Join("..", "..")
	for _, l := range locales {
		rel := filepath.Join("docs", l.lang, "vulnerabilities")
		want, err := os.ReadDir(filepath.Join(tmp, rel))
		require.NoError(t, err)
		got, err := os.ReadDir(filepath.Join(repo, rel))
		require.NoError(t, err)
		assert.Equal(t, len(want), len(got), "%s: file count differs", rel)
		for _, e := range want {
			generated, err := os.ReadFile(filepath.Join(tmp, rel, e.Name()))
			require.NoError(t, err)
			committed, err := os.ReadFile(filepath.Join(repo, rel, e.Name()))
			if assert.NoError(t, err, "%s/%s is missing: run go run ./internal/gendocs", rel, e.Name()) {
				assert.Equal(t, string(generated), string(committed), "%s/%s is stale: run go run ./internal/gendocs", rel, e.Name())
			}
		}
	}
}
