#!/bin/sh
# Makes the Pro edition's debs from this release's Community debs and the
# Pro build (uptight-pro's scripts/release-build.sh output): the same
# packages, maintainer scripts and units, with the Pro central binary or
# web tree swapped in, version <v>-0uptight1+pro1 (it sorts above
# <v>-0uptight1) and the Pro EULA as /usr/share/doc/<package>/copyright.
# CI's pro-assemble job and the owner's scripts/release-sign.sh both run
# it, so the two builds of the Pro debs are made the same way.
#
# usage: scripts/release/pro-debs.sh [--docker] VERSION DEBS PRO OUTDIR
#   DEBS    the Community debs of VERSION (build-debs.sh's output)
#   PRO     release-build.sh's output: EULA, stage/uptight-linux-<arch>,
#           stage/uptight-web/
#   OUTDIR  receives uptight_V-0uptight1+pro1_{amd64,arm64}.deb and
#           uptight-web_V-0uptight1+pro1_all.deb
#   --docker  runs repack-deb.sh in the pinned ubuntu:18.04 (CI and macOS
#             both use it, so the gzip and dpkg-deb are the same)
# Nothing here runs a host tool that writes package contents: the
# THIRD_PARTY_NOTICES.gz that dh_compress made is rewritten by repack-deb.sh
# --replace-gz, inside the container with --docker (Apple's gzip and GNU
# gzip give different bytes for the same input).
set -eu

die() { echo "pro-debs: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

DOCKER=
if [ "${1:-}" = --docker ]; then
	DOCKER=--docker
	shift
fi
[ $# -eq 4 ] || die "usage: pro-debs.sh [--docker] VERSION DEBS PRO OUTDIR"
V=$1
DEBS=$(cd "$2" && pwd)
PRO=$(cd "$3" && pwd)
mkdir -p "$4"
OUT=$(cd "$4" && pwd)
DEBVER=$V-0uptight1
PROVER=$DEBVER+pro1
[ -f "$PRO/EULA" ] || die "$PRO has no EULA"

repack() { "$here/repack-deb.sh" $DOCKER "$@" >/dev/null; }

# Under OUTDIR, not /tmp: with --docker, colima shares only the home
# directory.
TMP=$OUT/.pro-debs.$$
mkdir "$TMP"
trap 'rm -rf "$TMP"' EXIT
[ -f "$PRO/THIRD_PARTY_NOTICES" ] || die "$PRO has no THIRD_PARTY_NOTICES"

# notices DEB PKG prints the repack-deb.sh option and its argument (two
# lines) for the package's THIRD_PARTY_NOTICES (dh_compress gzips it when
# it is large).
notices() {
	_n=$("$here/deb-manifest.sh" "$1" | awk -v p="./usr/share/doc/$2/THIRD_PARTY_NOTICES" '$1 == "data" && ($2 == p || $2 == p ".gz") { print $2 }')
	case $_n in
		*.gz) printf '%s\n%s\n' --replace-gz "usr/share/doc/$2/THIRD_PARTY_NOTICES.gz=$PRO/THIRD_PARTY_NOTICES" ;;
		?*) printf '%s\n%s\n' --replace "usr/share/doc/$2/THIRD_PARTY_NOTICES=$PRO/THIRD_PARTY_NOTICES" ;;
		*) die "$(basename "$1") has no THIRD_PARTY_NOTICES" ;;
	esac
}

for a in amd64 arm64; do
	deb=$DEBS/uptight_${DEBVER}_$a.deb
	[ -f "$PRO/stage/uptight-linux-$a" ] || die "$PRO has no stage/uptight-linux-$a"
	n=$(notices "$deb" uptight) || exit 1
	repack --version "$PROVER" --replace "usr/bin/uptight=$PRO/stage/uptight-linux-$a" \
		"$(echo "$n" | sed -n 1p)" "$(echo "$n" | sed -n 2p)" --copyright "$PRO/EULA" "$deb" "$OUT/"
done

# The web deb holds only some of the tree's top-level entries (its
# debian/uptight-web.install); the Pro deb holds the same ones.
WEBDEB=$DEBS/uptight-web_${DEBVER}_all.deb
mkdir "$TMP/web"
"$here/deb-manifest.sh" "$WEBDEB" | awk '$1 == "data" && $2 ~ /^\.\/usr\/share\/uptight-web\/[^\/]+$/ { sub(/^\.\/usr\/share\/uptight-web\//, "", $2); print $2 }' >"$TMP/entries"
[ -s "$TMP/entries" ] || die "$WEBDEB has nothing under /usr/share/uptight-web"
while IFS= read -r e; do
	[ -e "$PRO/stage/uptight-web/$e" ] || die "the Pro web tree has no $e, which the Community deb ships"
	cp -Rp "$PRO/stage/uptight-web/$e" "$TMP/web/"
done <"$TMP/entries"
n=$(notices "$WEBDEB" uptight-web) || exit 1
repack --version "$PROVER" --replace-dir "usr/share/uptight-web=$TMP/web" \
	"$(echo "$n" | sed -n 1p)" "$(echo "$n" | sed -n 2p)" --copyright "$PRO/EULA" "$WEBDEB" "$OUT/"
ls -1 "$OUT"/*+pro1_*.deb
