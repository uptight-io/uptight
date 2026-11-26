package editiontest

import (
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/edition"
)

func TestWithAndWithoutRestore(t *testing.T) {
	before := edition.Current()
	t.Run("with", func(t *testing.T) {
		With(t, edition.Escalations, edition.Escalations)
		require.True(t, edition.Has(edition.Escalations))
		require.NotEqual(t, edition.Community, edition.Current().Edition)
		require.Equal(t, 1, countOf(edition.Current().Features, edition.Escalations))
		t.Run("without", func(t *testing.T) {
			Without(t, edition.Escalations)
			require.False(t, edition.Has(edition.Escalations))
		})
		require.True(t, edition.Has(edition.Escalations), "Without restores on cleanup")
	})
	require.Equal(t, before, edition.Current(), "With restores the previous edition, not Community")
}

func countOf(fs []edition.Feature, f edition.Feature) (n int) {
	for _, x := range fs {
		if x == f {
			n++
		}
	}
	return n
}
