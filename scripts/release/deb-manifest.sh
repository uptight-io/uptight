#!/bin/sh
# Prints the manifest of .deb files: what two builds of a package must
# agree on. Runs anywhere with Go (no dpkg needed), on CI and on the Mac.
#
# usage: scripts/release/deb-manifest.sh DEB...
#
# For each package (headed "== <file>" when there are several):
#   format <debian-binary>
#   control|data <path> <file|dir|symlink|...> <mode> <uid>/<gid> <user>/<group> <size> <sha256 | -> target>
#       every entry of control.tar and data.tar, sorted by path; mtimes are
#       left out
#   field <line>
#       the control file, line by line
# Two packages are the same build when their manifests are equal
# (diff <(deb-manifest.sh a.deb) <(deb-manifest.sh b.deb)): same control
# fields, maintainer scripts, conffiles, md5sums and files, with the same
# modes and owners.
set -eu
PROG=deb-manifest
. "$(dirname "$0")/lib.sh"

[ $# -gt 0 ] || die "usage: deb-manifest.sh DEB..."
for f in "$@"; do
	[ -f "$f" ] || die "$f does not exist"
done
# reltool runs from the repository root: make the paths absolute first.
n=$#
i=0
while [ $i -lt $n ]; do
	f=$1
	shift
	set -- "$@" "$(abspath "$f")"
	i=$((i + 1))
done
reltool manifest "$@"
