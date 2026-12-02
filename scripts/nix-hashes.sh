#!/bin/sh
# Refreshes vendorHash (Go modules) and npmDepsHash (web/package-lock.json) in
# flake.nix after go.sum or package-lock.json change, and checks that the shared
# vendorHash also fits uptight-agent. Usage: scripts/nix-hashes.sh
# (or make nix-hashes). Prints one status line per hash; exits non-zero, with
# flake.nix restored, on any build failure other than the expected hash mismatch.
#
# A fixed-output derivation's store path depends only on its name and declared
# hash, so building with the current hash would reuse the old output after the
# lockfile changes. Each hash is therefore first set to lib.fakeHash, which no
# output can match, so Nix always refetches and prints the real hash as "got:".
set -eu

cd "$(dirname "$0")/.."

fake=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
backup=$(mktemp "${TMPDIR:-/tmp}/nix-hashes.XXXXXX")
cp flake.nix "$backup"
restore() {
	cp "$backup" flake.nix
	rm -f "$backup"
}
trap 'restore; exit 1' INT TERM HUP
# shellcheck disable=SC2154 # status is set inside the trap string
trap 'status=$?; if [ "$status" != 0 ]; then restore; else rm -f "$backup"; fi' EXIT

# set_hash <name in flake.nix> <hash>: rewrites the single '<name> = "…";' line
set_hash() {
	sed -i.bak "s|^\([[:space:]]*$1 = \"\)[^\"]*\(\";\)|\1$2\2|" flake.nix
	rm flake.nix.bak
}

# refresh <name in flake.nix> <fixed-output attribute that uses it>
refresh() {
	name=$1
	attr=$2
	lines=$(grep -c "^[[:space:]]*$name = \"[^\"]*\";" flake.nix || true)
	if [ "$lines" != 1 ]; then
		echo "nix-hashes: want exactly one '$name = \"…\";' line in flake.nix, found $lines" >&2
		exit 1
	fi
	old=$(sed -n "s|^[[:space:]]*$name = \"\([^\"]*\)\";.*|\1|p" flake.nix)
	set_hash "$name" "$fake"
	if out=$(nix build --no-link "$attr" 2>&1); then
		echo "nix-hashes: $attr built with lib.fakeHash; is $name still used by it?" >&2
		exit 1
	fi
	hash=$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*got:[[:space:]]*//p')
	if [ -z "$hash" ]; then
		printf '%s\n' "$out" >&2
		echo "nix-hashes: building $attr failed without a hash mismatch" >&2
		exit 1
	fi
	set_hash "$name" "$hash"
	if [ "$hash" = "$old" ]; then
		echo "$name: unchanged"
	else
		echo "$name: updated $hash"
	fi
}

refresh vendorHash .#uptight.goModules
# uptight-agent shares vendorHash but vendors from a smaller source (no cmd/uptight):
# a module only cmd/uptight imports would give it a different hash
if ! out=$(nix build --no-link .#uptight-agent.goModules 2>&1); then
	printf '%s\n' "$out" >&2
	echo "nix-hashes: uptight-agent vendors different modules than uptight; give it its own vendorHash" >&2
	exit 1
fi
refresh npmDepsHash .#uptight-web.npmDeps
