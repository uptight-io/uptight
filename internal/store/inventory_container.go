package store

import (
	"slices"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
)

// cleanContainerItem returns a copy of a container or container-runtime
// item's payload with every text field passed through check.CleanText
// (CleanInventory); nil stays nil.
func cleanContainerItem(c *agentproto.ContainerItem) *agentproto.ContainerItem {
	if c == nil {
		return nil
	}
	out := *c
	for _, f := range []*string{&out.Runtime, &out.Image, &out.Project, &out.Service, &out.Watch,
		&out.Version, &out.APIVersion, &out.Socket} {
		*f = check.CleanText(*f)
	}
	out.Replicas = slices.Clone(c.Replicas)
	for i := range out.Replicas {
		r := &out.Replicas[i]
		r.Name, r.RestartPolicy = check.CleanText(r.Name), check.CleanText(r.RestartPolicy)
	}
	return &out
}
