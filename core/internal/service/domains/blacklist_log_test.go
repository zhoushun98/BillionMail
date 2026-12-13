package domains

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadBlacklistLog(t *testing.T) {
	dir := t.TempDir()
	old := DOMAIN_SCAN_LOG_PATH
	DOMAIN_SCAN_LOG_PATH = dir
	t.Cleanup(func() { DOMAIN_SCAN_LOG_PATH = old })

	logFile := filepath.Join(dir, "example.com_blcheck.txt")
	require.NoError(t, os.WriteFile(logFile, []byte("scan ok"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "jwt_secret"), []byte("SECRET"), 0600))
	require.NoError(t, os.Symlink(filepath.Join(dir, "jwt_secret"), filepath.Join(dir, "evil.com_blcheck.txt")))

	got, err := ReadBlacklistLog(logFile)
	require.NoError(t, err)
	assert.Equal(t, "scan ok", got)

	got, err = ReadBlacklistLog(filepath.Join(dir, "missing.com_blcheck.txt"))
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, p := range []string{
		filepath.Join(dir, "jwt_secret"),
		filepath.Join(dir, "evil.com_blcheck.txt"),
		filepath.Join(dir, "sub", "..", "..", "etc_blcheck.txt"),
		"/etc/passwd",
		"/dev/zero",
		filepath.Join(dir, "..", "x_blcheck.txt"),
	} {
		out, err := ReadBlacklistLog(p)
		assert.Error(t, err, p)
		assert.NotContains(t, out, "SECRET")
	}
}
