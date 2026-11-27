package mcpserver

// containerTools are the container inventory tools (Inventory → Containers).
var containerTools = []Tool{
	{
		Name: "list_containers", Title: "List containers", Route: "/api/v1/inventory/containers",
		Description: "The container inventory: one row per container item the agents report (a compose service with its replicas grouped, or a standalone container), whatever its verdict, plus watched ones no longer reported (state removed). Each row has server_id (for get_server), host, identity (the uptight.name label, else <project>/<service>, else the container name), state (running, stopped or removed), runtime, image, project, service, replicas, restart_policy, verdict (watch, ignore or waiting) with reason (decision, rule, default or kept), rule and note (why a default verdict, such as \"restart policy always or unless-stopped\" or \"label uptight.watch=true\"), watched and check (the check name, for get_check) with check_source (discovered: a discovery decision applies; agent_check: a config agent_checks entry watches it, which a decision does not change), the check's status, status_label, message and last_result_at (empty when not watched), and from its latest result health (healthy, unhealthy, starting, none without a health check, unknown without a result), running and total replicas, restarts, runs (crash-loop runs in the window), oom_killed and image_version. states and healths count the rows every other filter keeps; total and matched give the row counts before and after the filters. Use it for \"which containers are down or unhealthy\", \"what runs image X\" or \"why is this container not watched\". needs_agent lists the servers (server_id, host, version, needs) whose agent is too old to watch containers: theirs are neither listed nor watched until it is upgraded. Containers that are never inventoried (Kubernetes-managed, swarm tasks, --rm, CI) appear only as builtin_counts in get_server.",
		Params: []Param{
			enum("sort", "order: status (problems first, then unwatched; the default), host, name, image or restarts (most first)",
				"status", "host", "name", "image", "restarts"),
			str("status", "comma-separated check statuses to keep (watched rows only): up, warning, down, unknown"),
			str("state", "comma-separated states to keep: running, stopped, removed"),
			str("health", "comma-separated healths to keep: healthy, unhealthy, starting, none, unknown"),
			str("verdict", "comma-separated verdicts to keep: watch, ignore, waiting"),
			str("server", "keep this one server (its server_id, as get_server takes it)"),
			str("host", "keep the servers whose display host starts with this (case-insensitive)"),
			str("project", "keep this compose project (case-insensitive)"),
			str("image", "keep images containing this text, or with * or ? a pattern over the image name without registry host or tag (\"oauth2-proxy/*\")"),
			str("q", "case-insensitive text matched against host, identity, image, project, service and check name"),
			integer("page", "page number, starting at 1"),
			clamped("per_page", "containers per page (default 50, at most 200)", 50, 1, 200),
		},
		Narrow: "filter with status=down,warning, health=unhealthy, state, host, project or image, use a smaller per_page, or page through with page",
	},
}
