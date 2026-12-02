#!/bin/sh
# Builds the next apt index of the repository (suite "stable", components
# main and pro) from the published one and this release's packages. The
# index is left unsigned: the owner checks and signs Release offline.
#
# usage: scripts/release/apt-index.sh [--docker] -o OUT.tar (--prev DIR | --first)
#            [--keyring FILE] [--main DIR]... [--pro DIR]...
#   --prev DIR     a copy of the published dists/stable: its InRelease and
#                  the Packages (or Packages.gz) files it lists, at their
#                  paths (main/binary-amd64/Packages, ...). InRelease is
#                  checked with gpgv against the keyring, every Packages
#                  file against InRelease, and all their stanzas are kept.
#   --first        there is no published index yet
#   --keyring FILE the repository key (default ARCHIVE_KEYRING, else
#                  dist/keys/uptight-archive-keyring.gpg)
#   --main DIR     the .debs in DIR go to component main (Community:
#                  uptight, uptight-agent, uptight-web, the keyring)
#   --pro DIR      the .debs in DIR go to component pro (uptight and
#                  uptight-web at <v>-0uptight1+proN only)
#   --docker       runs in the pinned ubuntu:24.04 (otherwise needs
#                  apt-ftparchive, gpgv, dpkg-deb and GNU tar)
#
# OUT.tar holds, with fixed owners and mtimes:
#   dists/stable/Release                  unsigned; Origin and Label
#                                         "Uptight", Acquire-By-Hash
#   dists/stable/{main,pro}/binary-{amd64,arm64,armhf}/Packages{,.gz}
#   dists/stable/.../by-hash/SHA256/<sha256>   copies of those files
#   pool.txt   one line per package to upload:
#              <pool path> <sha256> <size> <file name in its --main/--pro DIR>
# A package already in the published index with the same name, version
# and architecture is not added again when it is the same file (the
# keyring, rebuilt identically by every release), and refused when it is
# not; so is a different file at a published pool path. Architecture: all
# packages are listed under every architecture.
set -eu
PROG=apt-index
. "$(dirname "$0")/lib.sh"

SUITE=stable
COMPONENTS="main pro"
ARCHES="amd64 arm64 armhf"

if [ "${1:-}" = --docker ] && [ "${RELEASE_IN_DOCKER:-0}" != 1 ]; then
	shift
	in_docker "$UBUNTU_2404_IMAGE" \
		"apt-get update -qq && apt-get install -y -qq --no-install-recommends apt-utils gpgv" \
		"$RELEASE_REPO/scripts/release/apt-index.sh" "$@"
	exit
fi
[ "${1:-}" != --docker ] || shift

OUT=
PREV=
FIRST=0
KEYRING=${ARCHIVE_KEYRING:-$RELEASE_REPO/dist/keys/uptight-archive-keyring.gpg}
MAIN_DIRS=
PRO_DIRS=
while [ $# -gt 0 ]; do
	case $1 in
		-o) [ $# -ge 2 ] || die "-o needs a file"; OUT=$(abspath "$2"); shift 2 ;;
		--prev) [ $# -ge 2 ] || die "--prev needs a directory"; PREV=$(abspath "$2"); shift 2 ;;
		--first) FIRST=1; shift ;;
		--keyring) [ $# -ge 2 ] || die "--keyring needs a file"; KEYRING=$(abspath "$2"); shift 2 ;;
		--main) [ $# -ge 2 ] || die "--main needs a directory"; MAIN_DIRS="$MAIN_DIRS $(abspath "$2")"; shift 2 ;;
		--pro) [ $# -ge 2 ] || die "--pro needs a directory"; PRO_DIRS="$PRO_DIRS $(abspath "$2")"; shift 2 ;;
		*) die "unknown argument $1" ;;
	esac
done
[ -n "$OUT" ] || die "usage: apt-index.sh [--docker] -o OUT.tar (--prev DIR | --first) [--keyring FILE] [--main DIR]... [--pro DIR]..."
[ -n "$PREV" ] || [ "$FIRST" = 1 ] || die "say --prev DIR (the published dists/$SUITE) or --first"
[ -z "$PREV" ] || [ "$FIRST" = 0 ] || die "--prev and --first are exclusive"
[ -n "$MAIN_DIRS$PRO_DIRS" ] || die "no --main or --pro packages"
for t in apt-ftparchive dpkg-deb gzip; do
	command -v "$t" >/dev/null 2>&1 || die "$t is needed (or --docker)"
done
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(date +%s)}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
ROOT=$TMP/root   # pool/ of the new packages, for apt-ftparchive
DIST=$TMP/out/dists/$SUITE
mkdir -p "$ROOT" "$DIST"

# --- the published index, verified
if [ -n "$PREV" ]; then
	command -v gpgv >/dev/null 2>&1 || die "gpgv is needed (or --docker)"
	[ -f "$KEYRING" ] || die "no keyring at $KEYRING"
	[ -f "$PREV/InRelease" ] || die "$PREV/InRelease does not exist"
	# --output - : GnuPG 2.5 writes "--output FILE" to FILE.part.
	gpgv --keyring "$KEYRING" --output - "$PREV/InRelease" >"$TMP/prev.Release" 2>"$TMP/gpgv.log" ||
		{ cat "$TMP/gpgv.log" >&2; die "$PREV/InRelease is not signed by $KEYRING"; }
	grep -qx "Suite: $SUITE" "$TMP/prev.Release" || die "the published Release is not suite $SUITE"
	# The SHA256 section: " <hash> <size> <path>".
	awk '/^SHA256:/ { on = 1; next } /^[^ ]/ { on = 0 } on && NF == 3 { print $1, $2, $3 }' "$TMP/prev.Release" >"$TMP/prev.sums"
fi

# prev_packages COMP ARCH writes the published Packages of COMP/ARCH to
# stdout (nothing when the published index has none), checked against the
# verified Release.
prev_packages() {
	[ -n "$PREV" ] || return 0
	for f in Packages Packages.gz; do
		p=$1/binary-$2/$f
		line=$(awk -v p="$p" '$3 == p' "$TMP/prev.sums")
		[ -n "$line" ] || continue
		[ -f "$PREV/$p" ] || continue
		want=${line%% *}
		size=$(echo "$line" | awk '{print $2}')
		got=$(sha256 "$PREV/$p" | cut -d' ' -f1)
		[ "$got" = "$want" ] || die "$PREV/$p does not match the published Release"
		[ "$(wc -c <"$PREV/$p" | tr -d ' ')" = "$size" ] || die "$PREV/$p has the wrong size"
		case $f in
			Packages) cat "$PREV/$p" ;;
			Packages.gz) gzip -dc "$PREV/$p" ;;
		esac
		return 0
	done
	if awk -v p="$1/binary-$2/Packages" '$3 == p || $3 == p ".gz"' "$TMP/prev.sums" | grep -q .; then
		die "the published Release lists $1/binary-$2/Packages, but $PREV has neither it nor its .gz"
	fi
}

# --- this release's packages, into pool/
: >"$TMP/pool.txt"
add_debs() {
	comp=$1
	shift
	for dir in "$@"; do
		[ -d "$dir" ] || die "$dir is not a directory"
		found=0
		for deb in "$dir"/*.deb; do
			[ -f "$deb" ] || continue
			found=1
			pkg=$(dpkg-deb -f "$deb" Package)
			ver=$(dpkg-deb -f "$deb" Version)
			arch=$(dpkg-deb -f "$deb" Architecture)
			src=$(dpkg-deb -f "$deb" Source | sed 's/ .*//')
			src=${src:-$pkg}
			case $comp/$pkg in
				main/uptight|main/uptight-agent|main/uptight-web|main/uptight-archive-keyring) ;;
				pro/uptight|pro/uptight-web) ;;
				*) die "$(basename "$deb"): $pkg does not belong in component $comp" ;;
			esac
			case $comp/$ver in
				pro/*+pro[0-9]*) ;;
				pro/*) die "$(basename "$deb"): a Pro version ends in +proN, not $ver" ;;
				main/*+pro*) die "$(basename "$deb"): $ver is a Pro version, not for main" ;;
			esac
			case $arch in all|amd64|arm64|armhf) ;; *) die "$(basename "$deb"): architecture $arch is not served" ;; esac
			case $src in lib?*) initial=$(printf '%s' "$src" | cut -c1-4) ;; *) initial=$(printf '%s' "$src" | cut -c1) ;; esac
			pool=pool/$comp/$initial/$src/${pkg}_${ver#*:}_$arch.deb
			[ ! -e "$ROOT/$pool" ] || die "two packages for $pool"
			mkdir -p "$ROOT/$(dirname "$pool")"
			cp "$deb" "$ROOT/$pool"
			echo "$pool $(sha256 "$deb" | cut -d' ' -f1) $(wc -c <"$deb" | tr -d ' ') $(basename "$deb")" >>"$TMP/pool.txt"
		done
		[ "$found" = 1 ] || die "no .deb in $dir"
	done
}
# shellcheck disable=SC2086 # the lists are space-separated absolute paths
add_debs main $MAIN_DIRS
# shellcheck disable=SC2086
add_debs pro $PRO_DIRS

FTP="-o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false"
: >"$TMP/skipped"
for comp in $COMPONENTS; do
	if [ -d "$ROOT/pool/$comp" ]; then
		# shellcheck disable=SC2086
		(cd "$ROOT" && apt-ftparchive $FTP packages "pool/$comp") >"$TMP/new.$comp"
	else
		: >"$TMP/new.$comp"
	fi
	for arch in $ARCHES; do
		d=$DIST/$comp/binary-$arch
		mkdir -p "$d"
		prev_packages "$comp" "$arch" >"$TMP/prev.$comp.$arch"
		# Paragraph mode: one stanza per record. The published stanzas
		# first, unchanged; then the new ones of this architecture (or
		# all), unless the same package version is already published.
		awk -v arch="$arch" -v skipped="$TMP/skipped" -v prevf="$TMP/prev.$comp.$arch" '
			BEGIN { RS = ""; FS = "\n" }
			function get(f,    i) {
				for (i = 1; i <= NF; i++) if (index($i, f ": ") == 1) return substr($i, length(f) + 3)
				return ""
			}
			FILENAME == prevf {
				k = get("Package") " " get("Version") " " get("Architecture")
				sha[k] = get("SHA256"); fsha[get("Filename")] = get("SHA256")
				printf "%s%s\n", (n++ ? "\n" : ""), $0
				next
			}
			{
				a = get("Architecture")
				if (a != arch && a != "all") next
				k = get("Package") " " get("Version") " " a
				s = get("SHA256"); f = get("Filename")
				if (k in sha) {
					if (sha[k] != s) { print "apt-index: " k " is already published as another file" > "/dev/stderr"; exit 3 }
					print f >> skipped
					next
				}
				if ((f in fsha) && fsha[f] != s) { print "apt-index: " f " is already published as another file" > "/dev/stderr"; exit 3 }
				printf "%s%s\n", (n++ ? "\n" : ""), $0
			}
		' "$TMP/prev.$comp.$arch" "$TMP/new.$comp" >"$d/Packages" || die "refused: a published package would change"
		gzip -9nc "$d/Packages" >"$d/Packages.gz"
	done
done

# Packages already published byte for byte are not uploaded again.
sort -u "$TMP/skipped" >"$TMP/skipped.u"
awk -v skipf="$TMP/skipped.u" 'FILENAME == skipf { skip[$1] = 1; next } !($1 in skip)' "$TMP/skipped.u" "$TMP/pool.txt" | LC_ALL=C sort >"$TMP/out/pool.txt"
if [ -s "$TMP/skipped.u" ]; then
	note "already published, not added again: $(tr '\n' ' ' <"$TMP/skipped.u")"
fi

# shellcheck disable=SC2086
(cd "$TMP/out" && apt-ftparchive $FTP \
	-o APT::FTPArchive::Release::Origin=Uptight \
	-o APT::FTPArchive::Release::Label=Uptight \
	-o APT::FTPArchive::Release::Suite=$SUITE \
	-o APT::FTPArchive::Release::Codename=$SUITE \
	-o "APT::FTPArchive::Release::Architectures=$ARCHES" \
	-o "APT::FTPArchive::Release::Components=$COMPONENTS" \
	-o "APT::FTPArchive::Release::Description=Uptight monitoring (https://uptight.io)" \
	-o APT::FTPArchive::Release::Acquire-By-Hash=yes \
	release "dists/$SUITE") >"$TMP/Release"
mv "$TMP/Release" "$DIST/Release"

for comp in $COMPONENTS; do
	for arch in $ARCHES; do
		d=$DIST/$comp/binary-$arch
		mkdir -p "$d/by-hash/SHA256"
		for f in Packages Packages.gz; do
			cp "$d/$f" "$d/by-hash/SHA256/$(sha256 "$d/$f" | cut -d' ' -f1)"
		done
	done
done

mkdir -p "$(dirname "$OUT")"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf "$OUT" -C "$TMP/out" dists pool.txt
give_back "$OUT"
note "$(wc -l <"$TMP/out/pool.txt" | tr -d ' ') package(s) to upload; index in $OUT"
