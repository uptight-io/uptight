#!/bin/sh
# Rewrites a built .deb: swaps files or whole directories, and changes its
# architecture or version. Everything else (maintainer scripts, units,
# conffiles, the other files) stays byte for byte as built.
#
# usage: scripts/release/repack-deb.sh [--docker] [options] IN.deb OUT
#   --arch ARCH          set Architecture (amd64, arm64, armhf); not for an
#                        Architecture: all package
#   --version VERSION    set Version (such as 0.13.0-0uptight1+pro1)
#   --replace PATH=FILE  replace the file PATH in the package (it must exist
#                        there) by FILE; its mode is kept
#   --replace-gz PATH=FILE
#                        the same for a gzipped PATH (such as a .gz that
#                        dh_compress made), with FILE compressed here by
#                        `gzip -9n`: with --docker, the pinned ubuntu:18.04's
#                        gzip, as dh_compress used, never the host's (GNU and
#                        Apple gzip give different bytes)
#   --replace-dir PATH=DIR
#                        replace the contents of the directory PATH (it must
#                        exist): each entry the package has in PATH is
#                        replaced, recursively, by DIR's entry of that name,
#                        which must exist; DIR's other entries are left
#                        out, as the package's debian/*.install left them
#                        out. A path the package had keeps its mode; a new
#                        directory is 0755, a new file 0644 (0755 when
#                        executable and not a .js, .css, .json or similar)
#   --copyright FILE     replace /usr/share/doc/<package>/copyright
#   --docker             run in the pinned ubuntu:18.04 (the only option
#                        allowed before the others)
# OUT is the new .deb, or a directory to write <package>_<version>_<arch>.deb
# into. It prints the path of the new .deb.
#
# md5sums and Installed-Size are recomputed, every mtime is set to
# SOURCE_DATE_EPOCH (default: the input's control file mtime, which is the
# original build's), and the package is built with
# dpkg-deb -Zgzip --root-owner-group, as dh_builddeb does here: a repack
# that changes nothing gives the input back byte for byte. Needs dpkg-deb
# (Debian/Ubuntu); elsewhere use --docker.
set -eu
PROG=repack-deb
. "$(dirname "$0")/lib.sh"

if [ "${1:-}" = --docker ] && [ "${RELEASE_IN_DOCKER:-0}" != 1 ]; then
	shift
	in_docker "$UBUNTU_1804_IMAGE" "true" "$RELEASE_REPO/scripts/release/repack-deb.sh" "$@"
	exit
fi
[ "${1:-}" != --docker ] || shift

ARCH=
NEWVERSION=
COPYRIGHT=
REPLACES=
while [ $# -gt 0 ]; do
	case $1 in
		--arch) [ $# -ge 2 ] || die "--arch needs a value"; ARCH=$2; shift 2 ;;
		--version) [ $# -ge 2 ] || die "--version needs a value"; NEWVERSION=$2; shift 2 ;;
		--copyright) [ $# -ge 2 ] || die "--copyright needs a file"; COPYRIGHT=$(abspath "$2"); shift 2 ;;
		--replace|--replace-dir|--replace-gz)
			[ $# -ge 2 ] || die "$1 needs PATH=SOURCE"
			case $2 in *=*) ;; *) die "$1 needs PATH=SOURCE, not $2" ;; esac
			REPLACES="$REPLACES
${1#--} ${2%%=*}=$(abspath "${2#*=}")"
			shift 2 ;;
		-*) die "unknown option $1" ;;
		*) break ;;
	esac
done
[ $# -eq 2 ] || die "usage: repack-deb.sh [--docker] [--arch A] [--version V] [--replace PATH=FILE]... [--replace-gz PATH=FILE]... [--replace-dir PATH=DIR]... [--copyright FILE] IN.deb OUT"
IN=$(abspath "$1")
OUT=$(abspath "$2")
[ -f "$IN" ] || die "$IN does not exist"
command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is needed (or --docker)"
case $ARCH in ''|amd64|arm64|armhf|i386) ;; *) die "--arch $ARCH is not amd64, arm64, armhf or i386" ;; esac
if [ -n "$NEWVERSION" ]; then
	printf '%s\n' "$NEWVERSION" | grep -Eqx '[0-9][A-Za-z0-9.+~-]*-[A-Za-z0-9.+~]+' || die "--version $NEWVERSION is not a Debian version with a revision"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PKG=$TMP/pkg
dpkg-deb -R "$IN" "$PKG"
CTRL=$PKG/DEBIAN/control

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(stat -c %Y "$CTRL")
fi
export SOURCE_DATE_EPOCH

field() { sed -n "s/^$1: //p" "$CTRL"; }
set_field() {
	grep -q "^$1: " "$CTRL" || die "$IN has no $1 field"
	sed -i "s|^$1: .*|$1: $2|" "$CTRL"
}
NAME=$(field Package)

# safe_path refuses empty or .. paths in the package.
safe_path() {
	_p=${1#/}
	_p=${_p#./}
	case "/$_p/" in
		*/../*|*/./*|//) die "bad path $1" ;;
	esac
	printf '%s\n' "$_p"
}

# replace_dir PATH SOURCE: see --replace-dir.
replace_dir() {
	path=$1
	src=$2
	if [ ! -d "$PKG/$path" ] || [ -L "$PKG/$path" ]; then die "$IN has no directory /$path to replace"; fi
	[ -d "$src" ] || die "$src is not a directory"
	# The modes the package had (dh_fixperms set them), by path.
	(cd "$PKG/$path" && find . -printf '%m %p\n') >"$TMP/modes"
	old=$TMP/old
	rm -rf "$old"
	mv "$PKG/$path" "$old"
	mkdir "$PKG/$path"
	chmod "$(stat -c %a "$old")" "$PKG/$path"
	# Each entry the package has there comes from SOURCE; SOURCE's others
	# are not packaged.
	for e in "$old"/* "$old"/.[!.]* "$old"/..?*; do
		[ -e "$e" ] || [ -L "$e" ] || continue
		name=$(basename "$e")
		[ -e "$src/$name" ] || [ -L "$src/$name" ] || die "$src has no $name, which /$path/$name in $IN needs"
		cp -RP "$src/$name" "$PKG/$path/$name"
	done
	rm -rf "$old"
	# Kept paths keep their mode. New ones: directories 0755; files 0644,
	# or 0755 when executable and not a .js, .css, .json or other data
	# file (as dh_fixperms does).
	(cd "$PKG/$path" && find . ! -type l -printf '%y %m %p\n') >"$TMP/new"
	while read -r type mode p; do
		want=$(awk -v p="$p" '$2 == p { print $1; exit }' "$TMP/modes")
		if [ -z "$want" ]; then
			case $type in
				d) want=755 ;;
				*)
					want=644
					case $mode in
						*[1357]?? | *[1357]? | *[1357])
							case $p in
								*.js|*.mjs|*.cjs|*.ts|*.css|*.map|*.json|*.md|*.txt|*.html|*.ejs|*.svg|*.png|*.jpg|*.jpeg|*.gif|*.ico|*.woff|*.woff2) ;;
								*) want=755 ;;
							esac ;;
					esac ;;
			esac
		fi
		chmod "$want" "$PKG/$path/$p"
	done <"$TMP/new"
}

printf '%s\n' "$REPLACES" >"$TMP/replaces"
while IFS= read -r line; do
	[ -n "$line" ] || continue
	kind=${line%% *}
	spec=${line#* }
	path=$(safe_path "${spec%%=*}")
	src=${spec#*=}
	case $kind in
		replace)
			if [ ! -f "$PKG/$path" ] || [ -L "$PKG/$path" ]; then die "$IN has no file /$path to replace"; fi
			[ -f "$src" ] || die "$src is not a file"
			mode=$(stat -c %a "$PKG/$path")
			cp "$src" "$PKG/$path"
			chmod "$mode" "$PKG/$path"
			;;
		replace-gz)
			if [ ! -f "$PKG/$path" ] || [ -L "$PKG/$path" ]; then die "$IN has no file /$path to replace"; fi
			case $path in *.gz) ;; *) die "--replace-gz: /$path is not a .gz" ;; esac
			[ -f "$src" ] || die "$src is not a file"
			mode=$(stat -c %a "$PKG/$path")
			gzip -9nc "$src" >"$PKG/$path"
			chmod "$mode" "$PKG/$path"
			;;
		replace-dir)
			replace_dir "$path" "$src"
			;;
	esac
done <"$TMP/replaces"

if [ -n "$COPYRIGHT" ]; then
	[ -f "$COPYRIGHT" ] || die "$COPYRIGHT is not a file"
	[ -f "$PKG/usr/share/doc/$NAME/copyright" ] || die "$IN has no /usr/share/doc/$NAME/copyright"
	cp "$COPYRIGHT" "$PKG/usr/share/doc/$NAME/copyright"
	chmod 0644 "$PKG/usr/share/doc/$NAME/copyright"
fi

if [ -n "$ARCH" ]; then
	[ "$(field Architecture)" != all ] || die "$NAME is Architecture: all"
	set_field Architecture "$ARCH"
fi
[ -z "$NEWVERSION" ] || set_field Version "$NEWVERSION"

# md5sums as dh_md5sums writes it: every file outside DEBIAN but the
# conffiles, sorted.
(
	cd "$PKG"
	find . -type f ! -path './DEBIAN/*' | sed 's|^\./||' | LC_ALL=C sort >"$TMP/files"
	if [ -f DEBIAN/conffiles ]; then
		sed 's|^/||' DEBIAN/conffiles | LC_ALL=C sort >"$TMP/conffiles"
		LC_ALL=C comm -23 "$TMP/files" "$TMP/conffiles" >"$TMP/files.md5"
	else
		cp "$TMP/files" "$TMP/files.md5"
	fi
	tr '\n' '\0' <"$TMP/files.md5" | xargs -r0 md5sum >DEBIAN/md5sums
	chmod 0644 DEBIAN/md5sums
)
# Installed-Size as dpkg-gencontrol computes it (it runs after
# dh_installdeb filled DEBIAN/, before control and md5sums exist): every
# entry of the tree, the tree and DEBIAN/ included, counts its size in KiB
# rounded up for a file or symlink, and 1 for anything else.
size=$(cd "$PKG" && find . ! -path ./DEBIAN/control ! -path ./DEBIAN/md5sums -printf '%y %s\n' |
	awk '$1 == "f" || $1 == "l" { t += int(($2 + 1023) / 1024); next } { t += 1 } END { print t + 0 }')
set_field Installed-Size "$size"

find "$PKG" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
if [ -d "$OUT" ]; then
	v=$(field Version)
	OUT=${OUT%/}/${NAME}_${v#*:}_$(field Architecture).deb
fi
dpkg-deb -Zgzip --root-owner-group -b "$PKG" "$OUT" >/dev/null
give_back "$OUT"
echo "$OUT"
