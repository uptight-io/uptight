package logging

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetupWritesStdoutAndFile(t *testing.T) {
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	path := filepath.Join(t.TempDir(), "uptight.log")
	require.NoError(t, os.WriteFile(path, []byte("earlier line\n"), 0o640))
	var out bytes.Buffer
	closeLog, err := Setup(&out, path)
	require.NoError(t, err)
	slog.Info("hello", "k", "v")
	closeLog()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "earlier line\n", "appends")
	require.Contains(t, string(data), `"msg":"hello","k":"v"`)
	require.Contains(t, out.String(), `"msg":"hello"`)
}

func TestSetupFallsBackToStdout(t *testing.T) {
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	var out bytes.Buffer
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	closeLog, err := Setup(&out, filepath.Join(blocker, "x.log")) // parent is a file
	require.ErrorContains(t, err, "open log file")
	defer closeLog()
	slog.Info("still logged")
	require.Contains(t, out.String(), "still logged")
}

func TestSetupCreatesLogDirectory(t *testing.T) {
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	path := filepath.Join(t.TempDir(), "uptight-agent", "uptight-agent.log")
	closeLog, err := Setup(&bytes.Buffer{}, path)
	require.NoError(t, err)
	slog.Info("x")
	closeLog()
	require.FileExists(t, path)
}
