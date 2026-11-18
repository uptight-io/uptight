package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAgentIDFromMachineID(t *testing.T) {
	dir := t.TempDir()
	mp := filepath.Join(dir, "machine-id")
	require.NoError(t, os.WriteFile(mp, []byte("abc\n"), 0o644))
	sum := sha256.Sum256([]byte("uptight-agent:abc"))
	want := hex.EncodeToString(sum[:])[:32]
	got, err := AgentID(mp, dir)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestAgentIDFallbackStable(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-machine-id")
	a, err := AgentID(missing, dir)
	require.NoError(t, err)
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{32}$`), a)
	b, err := AgentID(missing, dir)
	require.NoError(t, err)
	require.Equal(t, a, b)
	st, err := os.Stat(filepath.Join(dir, "agent-id"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
}

// F38 (ledger T10): a blank /etc/machine-id, or systemd's "uninitialized"
// placeholder, is never hashed into an id; the agent falls back to its
// saved random id.
func TestAgentIDUninitializedMachineID(t *testing.T) {
	for _, content := range []string{"\n", "uninitialized\n"} {
		dir := t.TempDir()
		mp := filepath.Join(dir, "machine-id")
		require.NoError(t, os.WriteFile(mp, []byte(content), 0o644))
		a, err := AgentID(mp, dir)
		require.NoError(t, err)
		sum := sha256.Sum256([]byte("uptight-agent:uninitialized"))
		require.NotEqual(t, hex.EncodeToString(sum[:])[:32], a, "%q", content)
		saved, err := os.ReadFile(filepath.Join(dir, "agent-id"))
		require.NoError(t, err, "%q", content)
		require.Equal(t, a+"\n", string(saved))
	}
}

func TestKeySaveLoadDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	k, err := LoadKey(dir, "id-a")
	require.NoError(t, err)
	require.Equal(t, "", k)
	require.NoError(t, SaveKey(dir, "id-a", "secret-key"))
	k, err = LoadKey(dir, "id-a")
	require.NoError(t, err)
	require.Equal(t, "secret-key", k)
	b, err := os.ReadFile(filepath.Join(dir, "agent.key"))
	require.NoError(t, err)
	require.Equal(t, "id-a\nsecret-key\n", string(b))
	st, err := os.Stat(filepath.Join(dir, "agent.key"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	require.NoError(t, DeleteKey(dir))
	k, err = LoadKey(dir, "id-a")
	require.NoError(t, err)
	require.Equal(t, "", k)
	require.NoError(t, DeleteKey(dir))
}

func TestKeyTiedToAgentID(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, SaveKey(dir, "id-a", "key-a"))
	k, err := LoadKey(dir, "id-b")
	require.NoError(t, err)
	require.Equal(t, "", k, "a key saved for another agent id is ignored")

	// The legacy one-line format belongs to whatever id loads it.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent.key"), []byte("legacy-key\n"), 0o600))
	k, err = LoadKey(dir, "id-b")
	require.NoError(t, err)
	require.Equal(t, "legacy-key", k)
}
