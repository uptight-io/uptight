package config

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"
)

// checkKeys returns an error naming the first mapping key not in allowed.
// yaml.v3's Node.Decode inside a custom unmarshaler does not inherit
// KnownFields(true), so custom unmarshalers enforce their allow-list here.
func checkKeys(n *yaml.Node, allowed ...string) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: expected a mapping", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if !slices.Contains(allowed, k.Value) {
			return fmt.Errorf("line %d: unknown key %q", k.Line, k.Value)
		}
	}
	return nil
}
