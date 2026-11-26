package mcpserver

// packageTools are the package inventory tools (Inventory → Packages).
var packageTools = []Tool{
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
}
