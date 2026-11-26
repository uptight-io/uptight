// Package mcpserver is Uptight's read-only MCP server. Every tool is a fixed
// allowlist entry that runs one GET /api/v1 route of the API mux in-process,
// so its output is the API's own output.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/config"
)

const (
	Path               = "/mcp"
	ActorPrefix        = "mcp:"
	DefaultLimit       = 50
	MaxLimit           = 500
	MaxResultBytes     = 100 * 1024
	CallTimeout        = 30 * time.Second
	MaxConcurrentCalls = 8
	maxArgLen          = 1024
	actorHeader        = "X-Forwarded-User" // read by server.actor
)

// Kind is the JSON type of a tool argument.
type Kind int

const (
	KindString  Kind = iota // a JSON string
	KindInt                 // a JSON integer, or a string of digits
	KindBool                // true sends "<name>=1"; false or absent sends nothing
	KindStrings             // a JSON array of strings, sent as repeated query keys
)

// Param is one typed argument of a tool. Its Name is the route's query key,
// or its path wildcard when Path is set.
type Param struct {
	Name        string
	Path        bool
	Kind        Kind
	Required    bool
	Enum        []string // KindString: the allowed values, when set
	Description string
	// KindInt with Clamp: an absent or null value, or one below Min, means
	// Default; one above Max means Max. A given value that was changed
	// yields the clamp note. Every clamped param has a Default.
	Clamp             bool
	Default, Min, Max int
}

// Tool is one allowlisted, read-only tool: a GET of Route on the API mux.
type Tool struct {
	Name, Title, Description string
	Route                    string // ServeMux path pattern, e.g. "/api/v1/checks/{name}"
	Params                   []Param
	Narrow                   string // how to narrow a truncated result (after "Narrow the query: ")
	YAML                     bool   // the route answers YAML (export_config)
	Total                    string // response header with the total match count, "" when none
	Paging                   string // with Total: fmt format of the paging note (shown, total, offset, next offset)
}

// Param descriptions shared by several tools.
const (
	descStatus    = "comma-separated statuses: up, warning, down, unknown. critical is a label, not a status: a disk, cpu, memory or io check whose status_label is critical has status down, so use status=down (add type=disk,cpu,memory,io for only those checks)"
	descLimit     = "maximum items to return (default 50, at most 500)"
	descOffset    = "items to skip, for the next page (the note gives it)"
	descBefore    = "RFC 3339 time cursor: next_cursor of the previous page"
	descBeforeID  = "id cursor: next_cursor of the previous page"
	descQ         = "case-insensitive text matched against check name, host and message"
	descCheckName = "exact check name, as in list_checks"
	descType      = "comma-separated check types, such as http,disk"
	descKind      = "config kind: checks, channels, alert-rules, escalations, oncall, services, discovery-rules, tag-rules, maintenance or status-pages"
)

func str(name, desc string) Param { return Param{Name: name, Kind: KindString, Description: desc} }

func enum(name, desc string, values ...string) Param {
	return Param{Name: name, Kind: KindString, Enum: values, Description: desc}
}

func pathStr(name, desc string) Param {
	return Param{Name: name, Path: true, Kind: KindString, Required: true, Description: desc}
}

func integer(name, desc string) Param { return Param{Name: name, Kind: KindInt, Description: desc} }

func boolean(name, desc string) Param { return Param{Name: name, Kind: KindBool, Description: desc} }

func strs(name, desc string) Param { return Param{Name: name, Kind: KindStrings, Description: desc} }

func clamped(name, desc string, def, lo, hi int) Param {
	return Param{Name: name, Kind: KindInt, Clamp: true, Default: def, Min: lo, Max: hi, Description: desc}
}

func limit() Param { return clamped("limit", descLimit, DefaultLimit, 1, MaxLimit) }

func kindSlugs() []string {
	s := make([]string, 0, len(config.UIKinds))
	for _, k := range config.UIKinds {
		s = append(s, k.Slug)
	}
	return s
}

func kindParam() Param {
	p := pathStr("kind", descKind)
	p.Enum = kindSlugs()
	return p
}

// Tools is the fixed allowlist, in this order.
var Tools = []Tool{
	{
		Name: "summary", Title: "Health summary", Route: "/api/v1/summary",
		Description: "Fleet-wide health counts: checks up, down, warning (warning counts include checks with an INTERMITTENT warning), unknown, muted and flapping; discovered items waiting for approval; agents total and silent; open incidents; failed or retrying alert deliveries and their channels; whether the live config is OK; and by_type, the check types with a down or warning check ({type, title, down, warning}; down includes critical), most down first. Call this first to see whether anything is wrong, then drill down with list_checks, dashboard or list_incidents.",
		Narrow:      "this result is small; call dashboard or list_checks for detail",
	},
	{
		Name: "dashboard", Title: "Dashboard", Route: "/api/v1/dashboard",
		Description: "The dashboard: checks grouped by server (view=server, the default), by service (view=service), by check type (view=type: one group per type such as disk, cpu, memory, io, http, pm2 or systemd, keyed type:<type>) or as one flat list (view=all), with status counts and hosts_affected (servers with a check of the group that is not up) per group and, for each check, its status, status_label, message, owner, host, intermittent (true while an INTERMITTENT warning incident is open: some of the last runs failed although fail_threshold never confirmed the check down; status then reads warning) and history_24h (24 characters, oldest hour first: o up, w warning, d down, - no data). Each check's status_label and each group's status_label read critical for a down disk, cpu, memory or io check; counts.critical is how many of counts.down those are. type_counts lists every check type across all checks (whatever the view, filters or page) with its counts and hosts_affected, most issues first: use it for \"how many disk problems are there, on how many servers\". by_type is the short form: only the types with a down or warning check, as {type, title, down, warning} (down includes critical), most down first. Sorted by problems first unless sort is set; sort=issues, critical, warning or hosts orders groups by their most problem rows, down rows, warning rows or hosts affected. Use it to see what is failing where. Paged with page and per_page (groups per page, or rows with view=all; default 10 here, at most 200).",
		Params: []Param{
			enum("view", "grouping: server (default), service, type (check type), or all for one flat list", "server", "service", "type", "all"),
			enum("sort", "order: problems first (default), name, type, most recent change, or groups with the most issues (down, warning and unknown), most down (critical), most warnings, or most hosts affected", "problems", "name", "type", "change", "issues", "critical", "warning", "hosts"),
			str("status", descStatus),
			str("type", descType),
			str("q", descQ),
			strs("tag", "tag filters as key:value, such as env:prod; repeat a key to allow several values"),
			strs("expand", "group keys to show in full, such as agent:<id> or service:<name>, as in the group's key"),
			strs("collapse", "group keys to collapse even when they have problems (their status and counts stay); expand wins over collapse"),
			integer("page", "page number, starting at 1"),
			clamped("per_page", "groups per page, or rows with view=all (default 10 here, at most 200)", 10, 1, 200),
		},
		Narrow: "filter with status=down,warning, type, tag or q, use a smaller per_page, or page through with page",
	},
	{
		Name: "list_checks", Title: "List checks", Route: "/api/v1/checks",
		Description: "Lists checks with their current status, status_label (critical for a down disk, cpu, memory or io check; status stays down), message, type, env, owner (git, ui, agent, internal, central (vulnerability alerts, listed only when owner=central or source=vulnerability is asked for)), source, host, agent_id, tags, services, interval, last result time, open incident id and intermittent (true while an INTERMITTENT warning incident is open: some of the last runs failed although fail_threshold never confirmed the check down; status then reads warning). Filters are comma-separated lists (status=down,warning; type=http,disk), agent is an agent id from list_agents, and q matches the name, host or message. Returns at most limit checks (default 50); a note gives the total and the next offset.",
		Params: []Param{
			str("status", descStatus),
			str("type", descType),
			str("env", "comma-separated environments, such as prod,staging"),
			str("owner", "comma-separated owners: git, ui, agent, internal, central (vulnerability alerts, listed only when owner=central or source=vulnerability is asked for)"),
			str("source", "comma-separated sources, such as config, heartbeat or disk"),
			str("agent", "agent id from list_agents: only that server's checks"),
			str("q", descQ),
			limit(),
			integer("offset", descOffset),
		},
		Narrow: "use a smaller limit or filter with status, type, env, owner, source, agent or q",
		Total:  "X-Total-Count",
		Paging: "Showing %d of %d matching checks (offset %d). Call list_checks again with offset=%d for more, or narrow with status, type, env, owner, source, agent or q.",
	},
	{
		Name: "get_check", Title: "Check detail", Route: "/api/v1/checks/{name}",
		Description: "Everything about one check by its exact name: current state with status_label (critical for a down disk, cpu, memory or io check; status stays down), definition YAML (secrets appear only as ${secret:name}; basic_auth passwords that are not secret references show as [redacted]), owner and whether the UI may edit it, effective interval, thresholds, certificate warn days and max_ms (slower is degraded), alert routing, services, active mutes, 24-hour uptime and latency, disk usage and effective disk thresholds (disk_spec) for disk checks, cpu, memory and io measurement (host) and effective thresholds (host_spec) for those checks, and its open incident id; intermittent (the open INTERMITTENT warning: failures of the last runs, the newest failure and its incident, or null) and settings.intermittent (enabled, failures, of). For a check with run_from, locations lists each location's status and quorum is the number that must agree. Use it after list_checks or dashboard points at a check.",
		Params:      []Param{pathStr("name", descCheckName)},
		Narrow:      "call check_results or check_history for the parts you need",
	},
	{
		Name: "check_results", Title: "Check results", Route: "/api/v1/checks/{name}/results",
		Description: "A check's stored results, newest first: time, status, status_label, latency, message, and for failures the HTTP steps, certificates, or disk or host measurement. problems=true returns only non-up results. Paged: pass next_cursor back as before. from and to limit the results to a time window (to is exclusive); before pages inside it. Use it to see when and how a check started failing.",
		Params: []Param{
			pathStr("name", descCheckName),
			limit(),
			str("before", descBefore),
			str("from", "RFC 3339 time: only results at or after it"),
			str("to", "RFC 3339 time: only results before it"),
			boolean("problems", "true for only the results that were not up"),
		},
		Narrow: "use a smaller limit, problems=true, or page with before",
	},
	{
		Name: "check_history", Title: "Check history", Route: "/api/v1/checks/{name}/history",
		Description: `A check's history for range 24h (default; hourly, the last 24 clock hours), 7d (hourly), 30d or 90d (UTC days): buckets with total, up, warning and down counts, average, minimum and maximum latency, for disk checks max_value and max_value2 (peak used and inode %), and for cpu, memory and io checks max_value (peak busy or used %) and max_value2 (peak pressure %); a summary (counts, avg_ms, max_ms, p95_ms over raw results when within raw retention, incidents_opened); latency (whether latency is a response time for this check: when false the latency figures mean nothing); monitored_since; and the incidents overlapping the range (at most 50, newest first, each with its current level and peak_level, and their level_label and peak_level_label). Use it for trends, "how long has this been flaky", "how slow is it" and "how full did this disk get".`,
		Params: []Param{
			pathStr("name", descCheckName),
			enum("range", "time range: 24h (default), 7d, 30d or 90d", "24h", "7d", "30d", "90d"),
		},
		Narrow: "use a shorter range",
	},
	{
		Name: "list_incidents", Title: "List incidents", Route: "/api/v1/incidents",
		Description: "Incidents (newest first unless sort is set) with check, type, env, severity, host, level, level_label (critical for a down disk, cpu, memory or io incident; level stays down; severity is the check's configured severity and is unrelated to level_label), opened and resolved times, duration, message, alert channels, ack, mute, alert group (storm or flapping) and kind (status, or intermittent for an INTERMITTENT warning opened because some of the check's last runs failed without the check going down). host is the agent's display host, or the host a data source reports. value is the live % of an open disk, cpu, memory or io incident (used, or busy for cpu and io), else null. state is open (default), recent (last 7 days) or all; filter by exact check name, env or severity, by check type (comma list) or by host (a case-insensitive prefix). sort is newest (default), oldest, level (down/critical before warning), duration (longest first) or value (highest live % first; other incidents follow, newest first). Paged: with sort=newest pass next_cursor back as before_id; with any sort pass next_offset back as offset.",
		Params: []Param{
			enum("state", "open (default), recent (last 7 days) or all", "open", "recent", "all"),
			str("check", "exact check name"),
			str("env", "exact environment, such as prod"),
			str("severity", "exact severity, such as critical"),
			str("type", descType),
			str("host", "host name prefix, case-insensitive, such as web or db-01"),
			enum("sort", "order: newest (default), oldest, level (down before warning), duration (longest first) or value (highest live used or busy % of open disk, cpu, memory and io incidents first)", "newest", "oldest", "level", "duration", "value"),
			limit(),
			integer("before_id", descBeforeID+" (sort=newest only; not with offset)"),
			integer("offset", "items to skip: next_offset of the previous page (any sort; not with before_id)"),
		},
		Narrow: "use a smaller limit, state=open, or filter with check, env, severity, type or host",
	},
	{
		Name: "get_incident", Title: "Incident detail", Route: "/api/v1/incidents/{id}",
		Description: "One incident by id with its level_label (critical for a down disk, cpu, memory or io incident; level stays down; severity is the check's configured severity and is unrelated to level_label), its kind (status, or intermittent for an INTERMITTENT warning opened because some of the check's last runs failed without the check going down) and its full timeline (opened, escalated, reminded, acknowledged, muted, resolved, and each alert delivery); timeline entries carry level_label when they have a level. Use it to explain what happened and who was told.",
		Params:      []Param{{Name: "id", Path: true, Kind: KindInt, Required: true, Description: "incident id, as in list_incidents"}},
		Narrow:      "this incident's timeline is long; call list_incidents with check=<name> for a summary",
	},
	{
		Name: "list_agents", Title: "List agents", Route: "/api/v1/agents",
		Description: "Enrolled uptight-agents (one per monitored server), sorted by host: id, hostname, display host, version, tags, last push time, whether it is silent or revoked, its number of checks, its clock skew, its upgrade state (ring, target version, state such as current, waiting, upgrading or failed, and why) and, with uptight-agent 0.9.0+, its vulnerability counts (vulnerabilities.actionable: CVEs to act on now; total: all open matches; call list_vulnerabilities with agent=<id> for the list). Returns at most limit agents (default 50); a note gives the total and the next offset. Use it to find a server's agent id. To find servers that stopped reporting on a large fleet, call list_checks with source=heartbeat and status=down (each agent has a heartbeat check <host>:agent). Tags include the host facts the agent reports, among them ip (the server's primary private IPv4), ips (all its IPv4 addresses) and, on EC2, ec2.local_ipv4 and ec2.public_ipv4. To find the server with an address, call dashboard with view=server and tag=ip:<address> (or tag=ec2.public_ipv4:<address>).",
		Params: []Param{
			limit(),
			integer("offset", descOffset),
		},
		Narrow: "use a smaller limit and page with offset; call list_checks with source=heartbeat,status=down for silent servers, or with agent=<id> for one server",
		Total:  "X-Total-Count",
		Paging: "Showing %d of %d agents (offset %d). Call list_agents again with offset=%d for more, or call list_checks with source=heartbeat,status=down for silent servers.",
	},
	{
		Name: "list_servers", Title: "List servers", Route: "/api/v1/servers",
		Description: "The server inventory: one row per server Uptight knows (today every enrolled, non-retired uptight-agent; source is \"agent\", and other sources may add rows whose agent is null), with id, source, display_host, hostname, last_seen_at, silent, status (the worst status of its checks: up, warning, down, or unknown when it has none), status_label (critical when it is down only through disk, cpu, memory or io checks), counts of its checks by status, facts (os, os_version, os_name, kernel, arch, virt, instance_type, availability_zone, ip, ips, ec2.local_ipv4, ec2.public_ipv4 as reported), tags, agent (id, version, revoked, enrolled_at) and, when the edition detects vulnerabilities, vulnerabilities (actionable and total). statuses counts every server by worst status; total and matched give the server counts before and after the filters. Use it to see which servers have problems, to find a server by name or IP, or to find servers that stopped reporting (sort=last_seen).",
		Params: []Param{
			enum("sort", "order: problems first (default), name, or last_seen (least recently seen first)", "problems", "name", "last_seen"),
			str("status", "comma-separated worst statuses to keep: up, warning, down, unknown (a server whose status_label is critical has status down)"),
			str("q", "case-insensitive text matched against display host, hostname, id and IP facts"),
			integer("page", "page number, starting at 1"),
			clamped("per_page", "servers per page (default 50, at most 200)", 50, 1, 200),
		},
		Narrow: "filter with status=down,warning or q, use a smaller per_page, or page through with page",
	},
	{
		Name: "get_server", Title: "Server detail", Route: "/api/v1/servers/{id}",
		Description: "One server by id (for an agent's server, its agent id, as in list_servers): its list_servers row plus checks, every live check of the server problems first with status, status_label, message, since and history_24h (24 characters, oldest hour first: o up, w warning, d down, - no data), and incidents, the open incidents of those checks newest first (level, level_label, kind, opened_at, message, acked_by, held, muted). Use it to see everything wrong on one server; call get_check or get_incident for more on one check or incident.",
		Params:      []Param{pathStr("id", "server id, as in list_servers")},
		Narrow:      "call list_checks with agent=<id> and status=down,warning for this server's problems only",
	},
	{
		Name: "list_disks", Title: "List disks", Route: "/api/v1/inventory/disks",
		Description: "The disk inventory: one row per live disk check across the fleet, from agents (discovered disks and agent_checks of kind disk) and from host data sources, with check (the check name, for get_check), host, server_id (for get_server), source (\"agent\" or \"<type>:<source name>\" such as push:telegraf), mount, fstype and device when reported, status and status_label (critical for a down disk; status stays down), message, used_pct, inodes_used_pct and size_bytes, used_bytes and avail_bytes from the latest measurement (null when there is none yet or the source reports no sizes), thresholds (warn_pct, crit_pct, inode_warn_pct, inode_crit_pct) and threshold_source: where the thresholds come from, the most specific config level that sets one of them: default (the built-in 85/95% or discovery.disk; threshold_name is discovery.disk when that block sets one), discovery_rule (threshold_name is the watch rule), agent_check (the agent_checks entry) or data_source (the source's disk block); threshold_file is that level's config file. statuses counts every disk by status; total and matched give the disk counts before and after the filters. Use it for \"which disks are fullest\", \"which disks will run out of space first\" (sort=free) or \"why does this disk alert at 90%\".",
		Params: []Param{
			enum("sort", "order: used (highest used % first, the default), free (fewest available bytes first), host or mount", "used", "free", "host", "mount"),
			str("status", "comma-separated disk statuses to keep: up, warning, down, unknown (a disk whose status_label is critical has status down)"),
			str("q", "case-insensitive text matched against host and mount"),
			integer("page", "page number, starting at 1"),
			clamped("per_page", "disks per page (default 50, at most 200)", 50, 1, 200),
		},
		Narrow: "filter with status=down,warning or q, use a smaller per_page, or page through with page",
	},
	{
		Name: "find_package", Title: "Find installed package", Route: "/api/v1/packages",
		Description: "The package inventory: the installed OS packages the agents report (uptight-agent 0.9.0 or later on Ubuntu, Debian and their derivatives through dpkg, and on NixOS; not macOS, Windows or FreeBSD; an agent with report_packages: false in agent.yaml reports none). Searches package names across the fleet: packages lists each name that contains q (case-insensitive; the name equal to q first, then by name) with servers (how many servers have it), version_count and versions (the newest 10, newest first, each with its server count); matched counts the names. exact is the package named name (case-sensitive), or without name the one named q exactly, with servers, versions (newest first, at most 200) and rows: one per server, version and arch, with server_id (for get_server), host, version, arch, source and source_version (the dpkg source package, empty when equal to the name and version), format (dpkg or nix) and reported_at (when central stored that server's current package list); by host, at most 500 rows (the first 500 by host; rows_total and truncated say when there are more; narrow with version or host); exact is null when no server searched has that name. coverage says which servers were searched (enrolled agents, not retired or revoked): servers, reporting (with a package list), unsupported (reasons a report has no list, with server counts), no_report (agents older than 0.9.0, or no report yet), truncated (lists cut at 20,000 packages) and building (lists central is still indexing after an upgrade, missing from the results until it is done; ask again shortly). Use it for \"which servers have openssl\", \"which version of bash runs where\" or \"is telnetd installed anywhere\".",
		Params: []Param{
			str("q", "case-insensitive substring of the package name, such as ssl; empty lists every name"),
			str("name", "exact package name, such as openssl: exact then lists the servers that have it"),
			str("host", "only servers whose display host starts with this (case-insensitive), or the server with this id"),
			str("version", "exact version: only those rows in exact"),
			integer("page", "page number of packages, starting at 1"),
			clamped("per_page", "package names per page (default 50, at most 200)", 50, 1, 200),
		},
		Narrow: "pass name for one package, version or host to narrow its servers, a longer q, or a smaller per_page",
	},
	{
		Name: "get_agent_upgrades", Title: "Agent upgrade rollout", Route: "/api/v1/agent-upgrades",
		Description: "The uptight-agent upgrade rollout central controls (agent_upgrades rings in the config repository): central's version, and per ring its target version, whether it is active, paused or halted (and why), its window (open now, until, next opening, UTC), its after gate (earlier ring, soak, ready of counted agents; not counted: offline agents in not_counted, and in opted_out agents below the target that never upgrade by themselves: auto_upgrade false, held, nix/docker, below 0.8.0), its canaries and its agent counts by upgrade state (current, waiting, upgrading, failed, gave_up, disabled, unmanaged, too_old, none). Per-agent upgrade state is in list_agents.",
		Narrow:      "this result is small: one entry per ring",
	},
	{
		Name: "list_discovered", Title: "Discovered items", Route: "/api/v1/discovered",
		Description: "Items the agents discovered (pm2 apps, Java and Node processes, systemd units, disks, and the cpu, memory and io of each host) that are waiting for approval (status=waiting, the default) or were ignored (status=ignored), grouped by kind and identity across hosts, with at most hosts_limit hosts per group (default 20 here, at most 500). A Java group's hosts carry the Java runtime their agent detected (vendor, version, vendor_source: release or path) and its vendors counts them. Watched items are checks and appear in list_checks instead; list_decisions gives the watch and ignore decisions.",
		Params: []Param{
			enum("status", "waiting (default) or ignored", "waiting", "ignored"),
			clamped("hosts_limit", "maximum hosts listed per group (default 20 here, at most 500)", 20, 1, 500),
		},
		Narrow: "use a smaller hosts_limit",
	},
	{
		Name: "list_decisions", Title: "Watch decisions", Route: "/api/v1/discovery/decisions",
		Description: "Every watch or ignore decision on a discovered item: id, kind, identity, action (watch or ignore), scope (agent_id and display_host for one server, empty for all servers), whether that server is retired, who made it and when, and for an all-servers decision how many servers report the item now (reporting). A decision beats discovery rules. Use it to explain why an item is watched or ignored.",
		Narrow:      "there are many decisions; call list_discovered with status=ignored for the ignored items grouped by kind and identity",
	},
	{
		Name: "list_mutes", Title: "List mutes", Route: "/api/v1/mutes",
		Description: "Mutes newest first: the active ones and those that ended in the last 7 days (active=true for active ones only), with target (check, server, service or tag selector), reason, who created it, start, end and whether it is active now. Use it to explain why a failing check sent no alert.",
		Params:      []Param{boolean("active", "true for only the mutes active now")},
		Narrow:      "pass active=true for the active mutes only",
	},
	{
		Name: "list_services", Title: "List services", Route: "/api/v1/services",
		Description: "Services (groups of checks) with their rolled-up status (up, degraded, down, unknown), how many members are up, and each member check with its status.",
		Narrow:      "call get_check for one member, or dashboard with view=service",
	},
	{
		Name: "config_status", Title: "Config status", Route: "/api/v1/config/status",
		Description: "The monitoring config's health: its source (git or directory), the live revision and when it was applied, the last reload with any problems or fetch failures, warnings, the uptight-config check, counts of UI-owned objects, pending notices, the cluster leader and nodes, the dead-man switch, and whether this MCP server is on (token names only).",
		Narrow:      "this result is small",
	},
	{
		Name: "list_config", Title: "List config objects", Route: "/api/v1/config/{kind}",
		Description: "Every config object of one kind (checks, channels, alert-rules, escalations, oncall, services, discovery-rules, tag-rules, maintenance, status-pages), from git and from the web UI, each with its owner, file, version and spec as YAML. Channel secrets and check basic_auth passwords are redacted and other secrets appear only as ${secret:name}.",
		Params:      []Param{kindParam()},
		Narrow:      "use get_check for one check, or export_config for one UI-owned object",
	},
	{
		Name: "export_config", Title: "Export config object", Route: "/api/v1/config/{kind}/{name}/export",
		Description: "One UI-owned config object as YAML ready to commit to the git config repo, with secrets only as ${secret:name} and check basic_auth passwords that are not secret references as [redacted]. Objects defined in git are not exported (the API answers 409; read them with list_config).",
		Params:      []Param{kindParam(), pathStr("name", "exact object name, as in list_config")},
		Narrow:      "this object is very large",
		YAML:        true,
	},
	{
		Name: "audit_log", Title: "Audit log", Route: "/api/v1/audit",
		Description: "The audit log newest first: who (actor) did what (action, such as incident.ack, mute.create, config.update, config.reload, agent.revoke) to which target (target_kind, target), with details. Filter by target_kind and exact target. Paged: pass next_cursor back as before_id. Needs Uptight Team or up; otherwise the API answers 403 with the reason (entries are still recorded).",
		Params: []Param{
			str("target_kind", "exact target kind, such as check, incident, mute or agent"),
			str("target", "exact target, such as a check name or incident id"),
			limit(),
			integer("before_id", descBeforeID),
		},
		Narrow: "use a smaller limit or filter with target_kind and target",
	},
	{
		Name: "cluster_status", Title: "Cluster status", Route: "/api/v1/cluster",
		Description: "The high-availability view of the node that answered (always the leader, since followers forward MCP): its role and epoch, the current leader and lease, every node seen in the last 24 hours with version and config health, and the dead-man switch status.",
		Narrow:      "this result is small",
	},
	{
		Name: "list_maintenance", Title: "Maintenance windows", Route: "/api/v1/maintenance",
		Description: "Every maintenance window with its targets, whether it is active now, the end of the current window and the start and end of the next one. Checks in an active window do not alert. Also lists ad-hoc windows opened through the API or the UI (for example by a deploy job), with who opened them, when they end and whether they ended early or expired.",
		Narrow:      "there are many maintenance windows; call list_config with kind=maintenance for their definitions",
	},
	{
		Name: "list_status_pages", Title: "Status pages", Route: "/api/v1/status-pages",
		Description: "The public status pages with their title, services and public URL path. Use list_config with kind=status-pages for their full definitions.",
		Narrow:      "there are many status pages",
	},
	{
		Name: "who_is_on_call", Title: "Who is on call", Route: "/api/v1/oncall",
		Description: "Every on-call rotation with who is on call now (the channel that is paged, after overrides) and until when, the shifts of the next 4 weeks with handoff times in UTC and the rotation's time zone, and the active and upcoming overrides with who created them and why. A rotation with not_running set is configured but nobody is paged from it (the running edition lacks escalation and on-call; not_running says why); alert rules still notify their own channels.",
		Narrow:      "there are many rotations; call list_config with kind=oncall for their definitions",
	},
	{
		Name: "incident_escalation", Title: "Incident escalation", Route: "/api/v1/incidents/{id}/escalation",
		Description: "The escalation chains of one incident (and of its storm group): each chain's state (running, paused with the reason, or stopped because it was acknowledged by someone, resolved, finished or removed), the steps sent with time and channels, and the next step with its due time and targets. When not_running is set, the running edition lacks escalation and on-call: no step is sent and chains do not advance (a chain may still read running), while the alert rule's own channels are still notified.",
		Params:      []Param{{Name: "id", Path: true, Kind: KindInt, Required: true, Description: "incident id, as in list_incidents"}},
		Narrow:      "this incident has a long escalation history; call get_incident for the timeline",
	},
}

// ToolByName returns the allowlisted tool named name.
func ToolByName(name string) (Tool, bool) {
	for _, t := range Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// InputSchema is t's JSON Schema: {"type":"object","properties":{...},
// "required":[...],"additionalProperties":false}. Strings carry "enum"
// when set and "maxLength":1024. Clamped integers carry "minimum",
// "maximum" and "default" (when Default != 0). KindStrings is
// {"type":"array","items":{"type":"string"}}. Every property has its
// "description". "required" is omitted when empty.
func (t Tool) InputSchema() map[string]any {
	props := map[string]any{}
	var required []string
	for _, p := range t.Params {
		s := map[string]any{"description": p.Description}
		switch p.Kind {
		case KindString:
			s["type"] = "string"
			s["maxLength"] = maxArgLen
			if len(p.Enum) > 0 {
				s["enum"] = p.Enum
			}
		case KindInt:
			s["type"] = "integer"
			if p.Clamp {
				s["minimum"] = p.Min
				s["maximum"] = p.Max
				if p.Default != 0 {
					s["default"] = p.Default
				}
			}
		case KindBool:
			s["type"] = "boolean"
		case KindStrings:
			s["type"] = "array"
			s["items"] = map[string]any{"type": "string"}
		}
		props[p.Name] = s
		if p.Required {
			required = append(required, p.Name)
		}
	}
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

// BuildRequest returns the internal request of a call of t: GET, no body,
// RemoteAddr "mcp", the header X-Forwarded-User: actor and no other header,
// the path from t.Route with each wildcard replaced by url.PathEscape of its
// value, and the query from url.Values.Encode. args is a JSON object, or
// empty/null for none. It errors on an unknown argument, a wrong type, a
// missing required argument, a value outside Enum, a path value that is
// empty, "." or "..", over maxArgLen bytes or holds an ASCII control
// character, a query string value over maxArgLen bytes, or a string array
// whose values total over maxArgLen bytes. The limits are per argument: the
// encoded query string as a whole is not capped, since the route is fixed
// and every value is url.Values-encoded. notes holds one clamp note per
// given value that was changed, in param order.
func BuildRequest(ctx context.Context, t Tool, args json.RawMessage, actor string) (req *http.Request, notes []string, err error) {
	vals, err := decodeArgs(t, args)
	if err != nil {
		return nil, nil, err
	}
	route := t.Route
	query := url.Values{}
	for _, p := range t.Params {
		raw, given := vals[p.Name]
		if !given && p.Required {
			return nil, nil, fmt.Errorf("%s is required", p.Name)
		}
		switch p.Kind {
		case KindString:
			if !given {
				continue
			}
			s, err := decodeString(p, raw)
			if err != nil {
				return nil, nil, err
			}
			if p.Path {
				if err := checkPathValue(p, s); err != nil {
					return nil, nil, err
				}
				route = strings.Replace(route, "{"+p.Name+"}", url.PathEscape(s), 1)
				continue
			}
			if s != "" {
				query.Set(p.Name, s)
			}
		case KindInt:
			if !given {
				if p.Clamp {
					query.Set(p.Name, strconv.Itoa(p.Default))
				}
				continue
			}
			n, err := decodeInt(p, raw)
			if err != nil {
				return nil, nil, err
			}
			if p.Clamp {
				used := n
				switch {
				case n < int64(p.Min):
					used = int64(p.Default)
				case n > int64(p.Max):
					used = int64(p.Max)
				}
				if used != n {
					notes = append(notes, fmt.Sprintf("%s %d is outside %d..%d; %d was used.", p.Name, n, p.Min, p.Max, used))
				}
				n = used
			}
			v := strconv.FormatInt(n, 10)
			if p.Path {
				route = strings.Replace(route, "{"+p.Name+"}", url.PathEscape(v), 1)
				continue
			}
			query.Set(p.Name, v)
		case KindBool:
			if !given {
				continue
			}
			b, err := decodeBool(p, raw)
			if err != nil {
				return nil, nil, err
			}
			if b {
				query.Set(p.Name, "1")
			}
		case KindStrings:
			if !given {
				continue
			}
			ss, err := decodeStrings(p, raw)
			if err != nil {
				return nil, nil, err
			}
			for _, s := range ss {
				query.Add(p.Name, s)
			}
		}
	}
	target := route
	if q := query.Encode(); q != "" {
		target += "?" + q
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "http://mcp"+target, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid arguments: %w", err)
	}
	req.Body = http.NoBody
	req.RemoteAddr = "mcp"
	req.RequestURI = req.URL.RequestURI()
	req.Header = http.Header{actorHeader: {actor}}
	return req, notes, nil
}

// decodeArgs returns the given arguments by name; null values are absent.
func decodeArgs(t Tool, args json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var m map[string]json.RawMessage
	if trimmed[0] != '{' || json.Unmarshal(trimmed, &m) != nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	known := map[string]bool{}
	for _, p := range t.Params {
		known[p.Name] = true
	}
	for name, v := range m {
		if !known[name] {
			return nil, fmt.Errorf("unknown argument %q", name)
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			delete(m, name)
		}
	}
	return m, nil
}

func decodeString(p Param, raw json.RawMessage) (string, error) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", fmt.Errorf("%s must be a string", p.Name)
	}
	if !p.Path && len(s) > maxArgLen {
		return "", fmt.Errorf("%s is too long", p.Name)
	}
	if len(p.Enum) > 0 && !(s == "" && !p.Path) {
		ok := false
		for _, e := range p.Enum {
			if s == e {
				ok = true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("%s must be one of %s", p.Name, strings.Join(p.Enum, ", "))
		}
	}
	return s, nil
}

func checkPathValue(p Param, s string) error {
	if s == "" || s == "." || s == ".." || len(s) > maxArgLen {
		return fmt.Errorf("invalid %s", p.Name)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return fmt.Errorf("invalid %s", p.Name)
		}
	}
	return nil
}

func decodeInt(p Param, raw json.RawMessage) (int64, error) {
	bad := fmt.Errorf("%s must be an integer", p.Name)
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil || !isDigits(s) {
			return 0, bad
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, bad
		}
		return n, nil
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&num) != nil {
		return 0, bad
	}
	if n, err := num.Int64(); err == nil {
		return n, nil
	}
	f, err := num.Float64()
	if err != nil || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
		return 0, bad
	}
	return int64(f), nil
}

// isDigits reports whether s is an optional '-' and one or more ASCII digits.
func isDigits(s string) bool {
	s = strings.TrimPrefix(s, "-")
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func decodeBool(p Param, raw json.RawMessage) (bool, error) {
	switch string(bytes.TrimSpace(raw)) {
	case "true", `"true"`:
		return true, nil
	case "false", `"false"`:
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", p.Name)
}

func decodeStrings(p Param, raw json.RawMessage) ([]string, error) {
	var ss []string
	if json.Unmarshal(raw, &ss) != nil {
		return nil, fmt.Errorf("%s must be an array of strings", p.Name)
	}
	n := 0
	for _, s := range ss {
		n += len(s)
	}
	if n > maxArgLen {
		return nil, fmt.Errorf("%s is too long", p.Name)
	}
	return ss, nil
}
