package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// DecodeStrict decodes data into v with unknown keys as errors, and refuses
// anything after the first YAML document.
//
// The decoder reads one document. A file whose settings start indented (an
// example line uncommented with its leading spaces) ends that document at
// the first line back at column 1, and everything after it would otherwise be
// ignored without an error.
func DecodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var rest yaml.Node
	if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {
		return errors.New(layoutProblem(data))
	}
	return nil
}

// layoutProblem explains why data is more than one YAML document: an indented
// first setting (with its line) or a real second document.
func layoutProblem(data []byte) string {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err == nil && len(doc.Content) > 0 {
		if root := doc.Content[0]; root.Kind == yaml.MappingNode && root.Column > 1 {
			return fmt.Sprintf("line %d starts with spaces, so the lines after the indented block were being ignored: "+
				"settings must start at the beginning of the line (remove the spaces left after uncommenting)", root.Line)
		}
	}
	return "only one YAML document is allowed: check for a '---' line or a line whose indentation does not match the settings above it"
}
