// Package noise holds the pure decisions behind storm grouping: when a burst
// of incidents of one check type shares a tag value, they are announced as one
// grouped alert instead of one alert each.
package noise

import (
	"slices"
	"time"
)

const (
	// StormThreshold is how many open incidents of one check type sharing a
	// tag value form a storm.
	StormThreshold = 10
	// StormWindow is how recently those incidents must have opened, and how
	// long after the last member a new incident may still join the storm.
	StormWindow = 2 * time.Minute
	// StormSettle is how long after a storm forms its grouped alert is sent,
	// so that it lists the members that joined in the meantime.
	StormSettle = 30 * time.Second
)

// Member is a candidate incident of a storm.
type Member struct {
	ID   int64
	Tags map[string]string
}

// neverKeys are per-host tag keys, which never describe a storm: agent and
// host, and the host's addresses (ip, ips and the EC2 IPv4s). Docker-bridged
// agents on different hosts can share ip=172.17.0.2, which would describe a
// false storm.
var neverKeys = []string{"agent", "host", "ip", "ips", "ec2.local_ipv4", "ec2.public_ipv4"}

// fallbackKeys are fleet-wide keys, picked only when no other key reaches the
// threshold.
var fallbackKeys = []string{"env"}

// PickStorm decides whether candidates form a storm around subject's tags.
// For each key of subject (except the neverKeys) it counts the candidates
// whose tag has the subject's value. The largest count of at least threshold
// wins, ties going to the alphabetically first key; env is picked only when no
// other key reaches the threshold. ids are the matching candidates' ids,
// ascending.
func PickStorm(subject map[string]string, candidates []Member, threshold int) (key, value string, ids []int64, ok bool) {
	keys := make([]string, 0, len(subject))
	for k := range subject {
		if !slices.Contains(neverKeys, k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	best, bestFallback := "", ""
	bestN, bestFallbackN := 0, 0
	for _, k := range keys {
		n := 0
		for _, c := range candidates {
			if v, has := c.Tags[k]; has && v == subject[k] {
				n++
			}
		}
		if n < threshold {
			continue
		}
		if slices.Contains(fallbackKeys, k) {
			if n > bestFallbackN {
				bestFallback, bestFallbackN = k, n
			}
		} else if n > bestN {
			best, bestN = k, n
		}
	}
	if bestN == 0 {
		best, bestN = bestFallback, bestFallbackN
	}
	if bestN == 0 {
		return "", "", nil, false
	}
	for _, c := range candidates {
		if v, has := c.Tags[best]; has && v == subject[best] {
			ids = append(ids, c.ID)
		}
	}
	slices.Sort(ids)
	return best, subject[best], ids, true
}
