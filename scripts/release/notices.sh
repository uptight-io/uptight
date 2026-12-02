#!/bin/sh
# Writes THIRD_PARTY_NOTICES: the licence texts of everything a release
# links or bundles. It works on the module this script sits in, so the Pro
# build (the open source tree with the overlay synced on top) runs its own
# copy with -t pro.
#
# usage: scripts/release/notices.sh [-o FILE] [-t TAGS] [-w WEBTREE] [PACKAGE...]
#   -o FILE     output (default stdout)
#   -t TAGS     Go build tags (pro for the Pro edition)
#   -w WEBTREE  a built and pruned web tree: its node_modules are listed
#   PACKAGE     Go main packages (default ./cmd/uptight ./cmd/uptight-agent)
#
# Listed: the Go toolchain (standard library and runtime), every Go module
# the packages link on linux, darwin, windows or freebsd (fails when one
# has no licence file), and every npm package in WEBTREE/node_modules with
# its declared licence and licence files. Sorted, so the same inputs give
# the same file. Uses the pinned Go (build-binaries.sh --go).
set -eu
PROG=notices
. "$(dirname "$0")/lib.sh"

OUT=
TAGS=
WEB=
while [ $# -gt 0 ]; do
	case $1 in
		-o) [ $# -ge 2 ] || die "-o needs a file"; OUT=$(abspath "$2"); shift 2 ;;
		-t) [ $# -ge 2 ] || die "-t needs tags"; TAGS=$2; shift 2 ;;
		-w) [ $# -ge 2 ] || die "-w needs a directory"; WEB=$(abspath "$2"); shift 2 ;;
		-*) die "unknown option $1" ;;
		*) break ;;
	esac
done
[ $# -gt 0 ] || set -- ./cmd/uptight ./cmd/uptight-agent

GO=$(relgo)
export GO
set -- -tags "$TAGS" "$@"
[ -z "$WEB" ] || set -- -web "$WEB" "$@"
[ -z "$OUT" ] || set -- -o "$OUT" "$@"
reltool notices "$@"
