package agents

import (
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
)

// Containers in Compute. What a container item's check is decided by lives
// in the kinds registry (internal/kinds/container.go) and reaches Compute
// through registryHooks:
//
//   - the verdict order is a decision, then a discovery rule (which may
//     select by image, rules_image.go), then the item's uptight.watch label
//     (Why.Chosen), then the default: watch when a replica's restart policy
//     is always or unless-stopped, else waiting;
//   - the spec's RemovedLevel is down for a chosen watch and a warning for a
//     default one, and a missing (removed) item keeps its previous choice;
//   - with the Docker runtime item reported, the systemd units docker.service
//     and containerd.service default to ignored, "covered by
//     <host>:docker-daemon";
//   - a container-runtime check is named <host>:<runtime>-daemon.
//
// This file registers what needs this package's types: the push sanitising
// of items and results (sanitize_container.go), and KeepItems for the
// containers inventory (GET /api/v1/inventory/containers).

func init() {
	registerKind(agentproto.ContainerKind, KindHooks{
		SanitizeItem: sanitizeContainerItem,
		ClearItem:    clearContainer,
		Result:       containerResult(agentproto.ContainerKind),
		KeepItems:    true,
	})
	registerKind(agentproto.ContainerRuntimeKind, KindHooks{
		SanitizeItem: sanitizeContainerItem,
		Result:       containerResult(agentproto.ContainerRuntimeKind),
		KeepItems:    true,
	})
}

// itemImage is a container item's image reference, which a discovery
// rule's image patterns match; "" for every other item.
func itemImage(it agentproto.InventoryItem) string {
	if it.Kind != agentproto.ContainerKind || it.Container == nil {
		return ""
	}
	return it.Container.Image
}

// clearContainer clears the container payload of an item of any kind but
// the container kinds (KindHooks.ClearItem; registered once, for both).
func clearContainer(it *agentproto.InventoryItem) {
	if it.Kind != agentproto.ContainerKind && it.Kind != agentproto.ContainerRuntimeKind {
		it.Container = nil
	}
}

// containerResult copies a result's container detail, sanitised, into res
// when it is of kind, the kind of the result's check.
func containerResult(kind string) func(r agentproto.ResultMsg, res *check.Result) {
	return func(r agentproto.ResultMsg, res *check.Result) {
		res.Container = sanitizeContainerInfo(kind, r.Container)
	}
}
