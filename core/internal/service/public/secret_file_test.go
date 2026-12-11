package public

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadOrCreateSecretFile_CreatesAndPersists(t *testing.T) {
	file := filepath.Join(t.TempDir(), "nested", "secret")

	first, err := LoadOrCreateSecretFile(file)
	require.NoError(t, err)
	assert.Len(t, first, 64, "32 random bytes, hex encoded")

	info, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	second, err := LoadOrCreateSecretFile(file)
	require.NoError(t, err)
	assert.Equal(t, first, second, "secret must survive restarts")
}

func TestLoadOrCreateSecretFile_Random(t *testing.T) {
	a, err := LoadOrCreateSecretFile(filepath.Join(t.TempDir(), "a"))
	require.NoError(t, err)
	b, err := LoadOrCreateSecretFile(filepath.Join(t.TempDir(), "b"))
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
}

func TestLoadOrCreateSecretFile_UsesExisting(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	existing := "0123456789abcdef0123456789abcdef0123456789abcdef"
	require.NoError(t, os.WriteFile(file, []byte(existing+"\n"), 0600))

	got, err := LoadOrCreateSecretFile(file)
	require.NoError(t, err)
	assert.Equal(t, existing, got)
}

func TestLoadOrCreateSecretFile_ReplacesWeak(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(file, []byte("short"), 0600))

	got, err := LoadOrCreateSecretFile(file)
	require.NoError(t, err)
	assert.Len(t, got, 64)
}
