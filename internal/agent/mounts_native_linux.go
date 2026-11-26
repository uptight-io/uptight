//go:build linux

package agent

import "uptight.io/uptight/internal/agent/discover"

// nativeMounts is the mount list of platforms without /proc; Linux reads
// mountinfo instead.
func nativeMounts() ([]discover.Mount, bool, error) { return nil, false, nil }
