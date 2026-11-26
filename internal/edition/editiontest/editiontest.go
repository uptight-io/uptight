// Package editiontest turns paid features on and off in tests.
package editiontest

import (
	"slices"
	"testing"

	"uptight.io/uptight/internal/edition"
)

// With adds fs to the running edition for the rest of the test (a
// Community edition becomes "team") and restores the previous edition in
// t.Cleanup. Tests that use it must not run in parallel.
func With(t testing.TB, fs ...edition.Feature) {
	t.Helper()
	prev := edition.Current()
	next := edition.Current()
	if next.Edition == edition.Community {
		next.Edition = "team"
	}
	for _, f := range fs {
		if !slices.Contains(next.Features, f) {
			next.Features = append(next.Features, f)
		}
	}
	edition.Set(next)
	t.Cleanup(func() { edition.Set(prev) })
}

// Without removes fs from the running edition for the rest of the test and
// restores the previous edition in t.Cleanup. It keeps the edition's other
// features, so it also holds in the Pro build's tests.
func Without(t testing.TB, fs ...edition.Feature) {
	t.Helper()
	prev := edition.Current()
	next := edition.Current()
	next.Features = slices.DeleteFunc(next.Features, func(f edition.Feature) bool { return slices.Contains(fs, f) })
	edition.Set(next)
	t.Cleanup(func() { edition.Set(prev) })
}
