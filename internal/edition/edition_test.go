package edition

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommunityByDefault(t *testing.T) {
	t.Cleanup(func() { Set(Info{}) })
	require.Equal(t, Info{Edition: Community, Features: []Feature{}}, Current())
	require.False(t, Has(Vulnerabilities))

	feats := []Feature{Vulnerabilities}
	Set(Info{Edition: "pro", Features: feats, Licensee: "Example Ltd"})
	feats[0] = HighAvailability // Set copied the slice
	require.True(t, Has(Vulnerabilities))
	require.False(t, Has(HighAvailability))
	got := Current()
	got.Features[0] = StatusPages // so did Current
	require.True(t, Has(Vulnerabilities))

	Set(Info{})
	require.Equal(t, Info{Edition: Community, Features: []Feature{}}, Current())
}

func TestStartRunsInOrder(t *testing.T) {
	t.Cleanup(func() { mu.Lock(); starters = nil; mu.Unlock() })
	var got []int
	OnStart(func(context.Context) { got = append(got, 1) })
	OnStart(func(context.Context) { got = append(got, 2) })
	Start(t.Context())
	require.Equal(t, []int{1, 2}, got)
}

func TestNeeds(t *testing.T) {
	require.Equal(t, "escalation and on-call need an Uptight Team license", Needs(Escalations))
	require.Equal(t, "the audit log needs an Uptight Team license", Needs(AuditLog))
	require.Equal(t, "pull_sources needs an Uptight Team license", Needs(PullSources))
}
