package mcpserver

// diskTools are the disk inventory tools (Inventory → Disks).
var diskTools = []Tool{
	{
		Name: "list_disks", Title: "List disks", Route: "/api/v1/inventory/disks",
		Description: "The disk inventory: one row per live disk check across the fleet, from agents (discovered disks and agent_checks of kind disk) and from host data sources, with check (the check name, for get_check), host, server_id (for get_server), source (\"agent\" or \"<type>:<source name>\" such as push:telegraf), mount, fstype and device when reported, status and status_label (critical for a down disk; status stays down), message, used_pct, inodes_used_pct and size_bytes, used_bytes and avail_bytes from the latest measurement (null when there is none yet or the source reports no sizes), thresholds (warn_pct, crit_pct, inode_warn_pct, inode_crit_pct) and threshold_source: where the thresholds come from, the most specific config level that sets one of them: default (the built-in 85/95% or discovery.disk; threshold_name is discovery.disk when that block sets one), discovery_rule (threshold_name is the watch rule), agent_check (the agent_checks entry) or data_source (the source's disk block); threshold_file is that level's config file. forecast is the fill-time forecast from the last 7 days of hourly peaks (null until central's first forecast after it starts): state (filling, not_filling or unknown) and reason (too_little_history, recent_drop, no_recent_data, irregular; flat, shrinking or slow for not_filling), resource (space or inodes, whichever reaches critical first), summary (\"full in about 3 days\", \"not filling\"; never a date), critical_in_hours and full_in_hours (null past 90 days), and per series (space, inodes) rate_pct_per_day, now_pct, critical_pct and the same estimates. statuses counts every disk by status; total and matched give the disk counts before and after the filters. Use it for \"which disks are fullest\", \"which disks will fill up first\" (sort=fill), \"which disks have the least space left\" (sort=free) or \"why does this disk alert at 90%\".",
		Params: []Param{
			enum("sort", "order: used (highest used % first, the default), fill (soonest to reach critical first, by forecast), free (fewest available bytes first), host or mount", "used", "fill", "free", "host", "mount"),
			str("status", "comma-separated disk statuses to keep: up, warning, down, unknown (a disk whose status_label is critical has status down)"),
			str("q", "case-insensitive text matched against host and mount"),
			integer("page", "page number, starting at 1"),
			clamped("per_page", "disks per page (default 50, at most 200)", 50, 1, 200),
		},
		Narrow: "filter with status=down,warning or q, use a smaller per_page, or page through with page",
	},
}
