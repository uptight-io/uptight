package config

import (
	"bytes"

	"go.yaml.in/yaml/v3"
)

func marshalIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ObjectYAML encodes one config object with no top-level key.
func ObjectYAML(obj any) ([]byte, error) { return marshalIndent(obj) }

// ExportYAML encodes obj wrapped under its YAML key so it can be pasted into
// the config repository as a file.
func ExportYAML(kind string, obj any) ([]byte, error) {
	k, ok := KindByDB(kind)
	if !ok {
		return nil, unknownKind(kind)
	}
	if kind == "discovery_rule" {
		return marshalIndent(map[string]any{"discovery": map[string]any{"rules": []any{obj}}})
	}
	return marshalIndent(map[string]any{k.YAMLKey: []any{obj}})
}
