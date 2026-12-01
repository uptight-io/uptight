#!/usr/bin/env bash
# Uploads a verified release to R2 (any S3 API) in the order that keeps
# every reader consistent: files before the indexes that name them, and
# InRelease last. Run only after verify-release.sh signed.
#
#   r2-upload.sh downloads --bucket B --version V --dir DIR [--pro-dir DIR] [--sums FILE]
#       Exactly the files the signed SHA256SUMS (default DIR/SHA256SUMS,
#       checked by verify-release.sh signed) lists, never a directory glob,
#       each checked against its sha256 there again:
#       uptight-agent/<v>/  the agent binaries and each one's .sig
#       uptight/<v>/        every other listed file of the Community release
#                           (central and web tarballs, extras, notices),
#                           SHA256SUMS and SHA256SUMS.asc
#       pro/<v>/            the listed pro/ files (the Pro tarballs, EULA,
#                           notices), from --pro-dir
#       The debs are listed too, but go to apt's pool/ (r2-upload.sh apt).
#   r2-upload.sh apt --bucket B --index DIR --plan FILE
#       pool/ (the new debs, as verify-index.sh --plan names them), then
#       dists/<suite>/ by-hash files, Packages files, Release and
#       Release.gpg, and InRelease last
#   r2-upload.sh latest --bucket B --version V
#       uptight-agent/LATEST (information only; installers never trust it)
#
# Versioned paths and pool/ are immutable: an object already there is left
# alone when its sha256 is the same, and is an error when it differs.
# They get "Cache-Control: public, max-age=31536000, immutable"; dists/ and
# LATEST get "public, max-age=60".
#
# --prefix P puts every key under P/ (the rehearsals share one test bucket:
# --prefix apt/<run id>, --prefix downloads/<run id>); an empty P is the
# bucket's root.
#
# Environment: R2_ENDPOINT (https://<account>.r2.cloudflarestorage.com),
# AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (the R2 token);
# DRY_RUN=1 prints what would be uploaded. Needs the aws CLI (v2).
set -euo pipefail

die() { echo "r2-upload: $*" >&2; exit 1; }

IMMUTABLE="public, max-age=31536000, immutable"
SHORT="public, max-age=60"

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

s3() {
	aws --endpoint-url "$R2_ENDPOINT" --region auto s3api "$@"
}

content_type() {
	case $1 in
	*.deb) echo application/vnd.debian.binary-package ;;
	*.tar.gz|*.tgz) echo application/gzip ;;
	*.gz) echo application/gzip ;;
	*.xz) echo application/x-xz ;;
	*.tar) echo application/x-tar ;;
	*.sig|*/SHA256SUMS|SHA256SUMS|*/LATEST|*/Release|*/InRelease|*/Packages|*.txt|*.service|*.plist|*.yaml|*.ps1|*.md) echo text/plain ;;
	*.asc|*.gpg) echo application/pgp-signature ;;
	*) echo application/octet-stream ;;
	esac
}

# put FILE KEY CACHE [immutable]
put() {
	local file=$1 key=$2 cache=$3 mode=${4:-} sum
	case $key in /*|*..*|*//*) die "refusing key $key" ;; esac
	key=$PREFIX$key
	sum=$(sha256 "$file")
	if [ "${DRY_RUN:-0}" = 1 ]; then
		echo "put s3://$BUCKET/$key ($cache) sha256 $sum"
		return
	fi
	if [ "$mode" = immutable ] && s3 head-object --bucket "$BUCKET" --key "$key" >/dev/null 2>&1; then
		local tmp
		tmp=$(mktemp)
		s3 get-object --bucket "$BUCKET" --key "$key" "$tmp" >/dev/null
		if [ "$(sha256 "$tmp")" = "$sum" ]; then
			rm -f "$tmp"
			echo "same s3://$BUCKET/$key"
			return
		fi
		rm -f "$tmp"
		die "s3://$BUCKET/$key is already there with different contents; published files never change"
	fi
	s3 put-object --bucket "$BUCKET" --key "$key" --body "$file" \
		--content-type "$(content_type "$key")" --cache-control "$cache" \
		--metadata "sha256=$sum" >/dev/null
	echo "put s3://$BUCKET/$key"
}

downloads() {
	local version="" dir="" pro="" sums="" h n f base
	while [ $# -gt 0 ]; do
		case $1 in
		--version) version=$2; shift 2 ;;
		--dir) dir=$2; shift 2 ;;
		--pro-dir) pro=$2; shift 2 ;;
		--sums) sums=$2; shift 2 ;;
		*) die "downloads: unknown argument $1" ;;
		esac
	done
	[ -n "$version" ] && [ -d "$dir" ] || die "downloads: need --version and --dir"
	[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "bad version $version"
	sums=${sums:-$dir/SHA256SUMS}
	[ -f "$sums" ] && [ -f "$dir/SHA256SUMS.asc" ] || die "downloads: no SHA256SUMS and SHA256SUMS.asc"
	# listed FILE HASH: the file is the one SHA256SUMS names.
	listed() {
		[ -f "$1" ] || die "$1 is in SHA256SUMS but missing"
		[ "$(sha256 "$1")" = "$2" ] || die "$1 does not match SHA256SUMS"
	}
	while read -r h n; do
		[[ $h =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS: bad line"
		case $n in image:*) continue ;; esac
		base=${n#pro/}
		[[ $base =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || die "SHA256SUMS names $n"
		if [ "$base" != "$n" ]; then
			[ -n "$pro" ] || die "SHA256SUMS lists $n, but there is no --pro-dir"
			f=$pro/$base
			listed "$f" "$h"
			case $base in *.deb) continue ;; esac
			put "$f" "pro/$version/$base" "$IMMUTABLE" immutable
			continue
		fi
		f=$dir/$n
		listed "$f" "$h"
		case $n in
		*.deb) ;;
		uptight-agent-"$version"-*)
			[ -f "$f.sig" ] || die "$n has no .sig"
			put "$f" "uptight-agent/$version/$n" "$IMMUTABLE" immutable
			put "$f.sig" "uptight-agent/$version/$n.sig" "$IMMUTABLE" immutable
			;;
		*) put "$f" "uptight/$version/$n" "$IMMUTABLE" immutable ;;
		esac
	done <"$sums"
	put "$sums" "uptight/$version/SHA256SUMS" "$IMMUTABLE" immutable
	put "$dir/SHA256SUMS.asc" "uptight/$version/SHA256SUMS.asc" "$IMMUTABLE" immutable
}

apt() {
	local index="" plan="" suite=stable deb key d rel
	while [ $# -gt 0 ]; do
		case $1 in
		--index) index=$2; shift 2 ;;
		--plan) plan=$2; shift 2 ;;
		--suite) suite=$2; shift 2 ;;
		*) die "apt: unknown argument $1" ;;
		esac
	done
	d=$index/dists/$suite
	[ -f "$d/InRelease" ] && [ -f "$d/Release" ] && [ -f "$d/Release.gpg" ] && [ -f "$plan" ] ||
		die "apt: need --index with dists/$suite/{Release,Release.gpg,InRelease} and --plan"
	# 1. pool/
	while read -r deb key; do
		[ -n "$deb" ] || continue
		case $key in pool/*.deb) ;; *) die "plan: $key is not a pool path" ;; esac
		put "$deb" "$key" "$IMMUTABLE" immutable
	done <"$plan"
	# 2. by-hash files, 3. the Packages files, 4. Release and Release.gpg
	(cd "$d" && find . -path '*/by-hash/*' -type f | sed 's|^\./||' | LC_ALL=C sort) | while read -r rel; do
		put "$d/$rel" "dists/$suite/$rel" "$IMMUTABLE"
	done
	(cd "$d" && find . -type f ! -path '*/by-hash/*' ! -name Release ! -name Release.gpg ! -name InRelease | sed 's|^\./||' | LC_ALL=C sort) | while read -r rel; do
		put "$d/$rel" "dists/$suite/$rel" "$SHORT"
	done
	put "$d/Release" "dists/$suite/Release" "$SHORT"
	put "$d/Release.gpg" "dists/$suite/Release.gpg" "$SHORT"
	# 5. InRelease last: apt reads it first, so nothing it names is missing.
	put "$d/InRelease" "dists/$suite/InRelease" "$SHORT"
}

latest() {
	local version="" tmp
	while [ $# -gt 0 ]; do
		case $1 in
		--version) version=$2; shift 2 ;;
		*) die "latest: unknown argument $1" ;;
		esac
	done
	[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "bad version $version"
	tmp=$(mktemp)
	printf '%s\n' "$version" >"$tmp"
	put "$tmp" uptight-agent/LATEST "$SHORT"
	rm -f "$tmp"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
BUCKET=""
PREFIX=""
args=()
while [ $# -gt 0 ]; do
	case $1 in
	--bucket) BUCKET=$2; shift 2 ;;
	--prefix) PREFIX=${2%/}; PREFIX=${PREFIX:+$PREFIX/}; shift 2 ;;
	*) args+=("$1"); shift ;;
	esac
done
[ -n "$BUCKET" ] || die "need --bucket"
case $PREFIX in /*|*..*|*//*) die "bad --prefix $PREFIX" ;; esac
[ ${#args[@]} -gt 0 ] || die "nothing to do (see the top of $0)"
if [ "${DRY_RUN:-0}" != 1 ]; then
	[ -n "${R2_ENDPOINT:-}" ] || die "R2_ENDPOINT is not set"
	command -v aws >/dev/null 2>&1 || die "the aws CLI is not installed"
fi
case $cmd in
downloads) downloads "${args[@]}" ;;
apt) apt "${args[@]}" ;;
latest) latest "${args[@]}" ;;
*) sed -n '2,/^set -e/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2 ;;
esac
