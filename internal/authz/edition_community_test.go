//go:build !pro

package authz

// The open source build: internal/server is read without build tags, and
// there are no edition routes, so no edition golden file.
var (
	testBuildTags []string
	editionGolden = ""
)
