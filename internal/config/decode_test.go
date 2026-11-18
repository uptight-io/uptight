package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeStrictRejectsIndentedAndExtraDocuments(t *testing.T) {
	type doc struct {
		A string `yaml:"a"`
		B string `yaml:"b"`
	}
	var d doc
	err := DecodeStrict([]byte("# example\n  a: 1\nb: 2\n"), &d)
	require.ErrorContains(t, err, "line 2 starts with spaces")
	require.ErrorContains(t, DecodeStrict([]byte("a: 1\n---\nb: 2\n"), &d), "only one YAML document")
	require.ErrorContains(t, DecodeStrict([]byte("a: 1\nc: 2\n"), &d), "field c not found")
	d = doc{}
	require.NoError(t, DecodeStrict([]byte("  a: 1\n  b: 2\n"), &d), "consistently indented is one document")
	require.Equal(t, doc{A: "1", B: "2"}, d)
	require.NoError(t, DecodeStrict([]byte(""), &d), "an empty file is fine")
}

func TestLoadServerConfigRejectsIndentedSettings(t *testing.T) {
	p := t.TempDir() + "/server.yaml"
	require.NoError(t, os.WriteFile(p, []byte("   listen: 0.0.0.0:8090\nlisten: 127.0.0.1:8090\napi_token: x\n"), 0o600))
	_, err := LoadServerConfig(p)
	require.ErrorContains(t, err, "line 1 starts with spaces")
}

func TestLoadBytesRejectsIndentedSettings(t *testing.T) {
	_, _, _, err := LoadBytes([]byte("  checks: []\nchannels: []\n"), "a.yaml")
	require.ErrorContains(t, err, "a.yaml: line 1 starts with spaces")
}
