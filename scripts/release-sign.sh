#!/usr/bin/env bash
# P2 of a release, on the owner's Mac: rebuild the release locally from the
# tags, compare CI's draft release with the rebuild, check CI's apt index,
# then sign the owner's own files and hand over to publish.yml.
#
# The key volume must NOT be mounted when it starts: the rebuild runs build
# tooling from npm (web/node_modules), which must never see the keys. Only
# after every check passed does it ask for the volume, wait for it, and
# sign; unmount it again when it is done (hdiutil detach /Volumes/UptightKeys). See the README's "Releasing" section and
# docs/release-pipeline-plan.md (uptight-pro).
#
#   scripts/release-sign.sh [options] VERSION
#
# Steps (each failure stops everything; nothing is signed or uploaded
# until every check passed):
#   1. clean worktrees of uptight@VERSION and uptight-pro@VERSION (the tags
#      must exist locally; --expect-commit / --expect-pro-commit pin them)
#   2. the local rebuild with the tag's own scripts: build-binaries.sh,
#      build-debs.sh (in docker, ubuntu:18.04), uptight-pro's
#      scripts/release-build.sh and pro-debs.sh (the Pro debs)
#   3. `gh release download VERSION` into a new directory. NOTHING from it
#      is ever executed: its files are made non-executable and only read
#   4. verify-release.sh compare: every file, the Pro bundle, and every
#      image digest in IMAGES (exported, never run) against the rebuild;
#      verify-release.sh scan: no secret anywhere
#   5. verify-index.sh: CI's apt index against the verified debs and the
#      previous signed index (fetched from https://apt.uptight.io and
#      checked with gpgv in step 1, so a missing one fails at once)
#   6. SHA256SUMS, computed here
#   7. waits for the key volume, then signs: the LOCAL agents with
#      uptight-release (built from the tag),
#      Release (InRelease and Release.gpg) and SHA256SUMS with gpg; then
#      runs publish.yml's own checks (verify-release.sh signed) on the result
#   8. `gh release upload` of the signatures, apt-signatures-VERSION.tar,
#      SHA256SUMS and SHA256SUMS.asc
#   9. `gh workflow run publish.yml -f version=VERSION`
#
# Options:
#   --pro DIR              uptight-pro clone to make the Pro worktree from
#                          (default ../uptight-pro next to this checkout)
#   --work DIR             work directory (default build/release-sign/VERSION;
#                          emptied first)
#   --key FILE             release private key (default
#                          /Volumes/UptightKeys/release-1.key)
#   --gnupghome DIR        GNUPGHOME holding the apt signing key (default
#                          /Volumes/UptightKeys/gnupg)
#   --gpg-key FPR          the apt signing key (default: the primary key of
#                          the tag's dist/keys/uptight-archive-keyring.gpg)
#   --repo OWNER/NAME      the GitHub repository (default uptight-io/uptight)
#   --image-prefix P       the image registry prefix (default ghcr.io/uptight-io)
#   --previous DIR         the previous index (dists/stable/InRelease and its
#                          Packages files) instead of fetching it
#   --first-release        there is no previous index (the very first
#                          release: apt.uptight.io has no InRelease yet)
#   --expect-commit SHA, --expect-pro-commit SHA
#                          refuse tags that point elsewhere
#   --no-upload            stop after step 7; the results stay in WORK/out
#
# Rehearsals and tests only (all need --test-keys):
#   --test-keys DIR        throwaway keys in DIR (made when DIR is empty or
#                          missing: release.key, release.pub, gnupg/,
#                          keyring.gpg); the real key volume is never read
#   --tree DIR, --pro-tree DIR
#                          use these checkouts instead of tag worktrees
#   --local-rebuild DIR, --pro-rebuild DIR
#                          use these builds as "the local rebuild" (CI's
#                          dry run uses its own build here, and a second
#                          job rebuilds independently)
#   --from DIR             CI's release files from DIR instead of gh
#   --no-images            skip the image checks
#
#   scripts/release-sign.sh --make-test-keys DIR
#       makes throwaway keys only, and prints the release public key.
#
# Needs: git, go, python3, gpg and gpgv, gh (unless --from and
# --no-upload), docker (colima: the debs, and the images' Alpine packages,
# checked in the pinned base image), crane (or docker buildx), curl.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
self_repo=$(cd "$here/.." && pwd)
VERIFY_RELEASE=$here/release/verify-release.sh
VERIFY_INDEX=$here/release/verify-index.sh

die() { echo "release-sign: $*" >&2; exit 1; }
step() { echo "" >&2; echo "== release-sign: $*" >&2; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is not installed${2:+ ($2)}"; }

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# make_test_keys DIR: throwaway release and apt keys, for rehearsals.
make_test_keys() {
	local dir=$1 go
	mkdir -p "$dir"
	dir=$(cd "$dir" && pwd)
	if [ -f "$dir/release.key" ] && [ -f "$dir/keyring.gpg" ]; then
		cat "$dir/release.pub"
		return
	fi
	[ -z "$(ls -A "$dir")" ] || die "$dir is neither empty nor a test key directory"
	need gpg
	go=${GO:-go}
	(cd "$self_repo" && GOTOOLCHAIN=${GOTOOLCHAIN:-local} "$go" run ./cmd/uptight-release keygen -out "$dir/release.key") >"$dir/release.pub"
	mkdir -m 0700 "$dir/gnupg"
	GNUPGHOME=$dir/gnupg gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
		--quick-generate-key "Uptight Test Archive Key (throwaway) <test@invalid>" ed25519 sign never
	GNUPGHOME=$dir/gnupg gpg --batch --export >"$dir/keyring.gpg"
	echo "TEST KEYS: throwaway, for rehearsals only" >"$dir/README"
	cat "$dir/release.pub"
}

VERSION="" PRO_CLONE="" WORK="" KEY=/Volumes/UptightKeys/release-1.key GNUPG=/Volumes/UptightKeys/gnupg FPR=""
REPO=uptight-io/uptight PREFIX=ghcr.io/uptight-io PREVIOUS="" FIRST=0 EXPECT="" EXPECT_PRO="" UPLOAD=1
TEST_KEYS="" TREE="" PRO_TREE="" LOCAL_REBUILD="" PRO_REBUILD="" FROM="" IMAGES=1
while [ $# -gt 0 ]; do
	case $1 in
	--make-test-keys) [ $# -eq 2 ] || die "usage: --make-test-keys DIR"; make_test_keys "$2"; exit 0 ;;
	--pro) PRO_CLONE=$2; shift 2 ;;
	--work) WORK=$2; shift 2 ;;
	--key) KEY=$2; shift 2 ;;
	--gnupghome) GNUPG=$2; shift 2 ;;
	--gpg-key) FPR=$2; shift 2 ;;
	--repo) REPO=$2; shift 2 ;;
	--image-prefix) PREFIX=$2; shift 2 ;;
	--previous) PREVIOUS=$2; shift 2 ;;
	--first-release) FIRST=1; shift ;;
	--expect-commit) EXPECT=$2; shift 2 ;;
	--expect-pro-commit) EXPECT_PRO=$2; shift 2 ;;
	--no-upload) UPLOAD=0; shift ;;
	--test-keys) TEST_KEYS=$2; shift 2 ;;
	--tree) TREE=$2; shift 2 ;;
	--pro-tree) PRO_TREE=$2; shift 2 ;;
	--local-rebuild) LOCAL_REBUILD=$2; shift 2 ;;
	--pro-rebuild) PRO_REBUILD=$2; shift 2 ;;
	--from) FROM=$2; shift 2 ;;
	--no-images) IMAGES=0; shift ;;
	-*) die "unknown option $1" ;;
	*) [ -z "$VERSION" ] || die "one VERSION only"; VERSION=$1; shift ;;
	esac
done
[ -n "$VERSION" ] || die "usage: scripts/release-sign.sh [options] VERSION (see the top of the script)"
echo "$VERSION" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' || die "VERSION $VERSION is not x.y.z"
if [ -z "$TEST_KEYS" ]; then
	for o in "$TREE" "$PRO_TREE" "$LOCAL_REBUILD" "$PRO_REBUILD"; do
		[ -z "$o" ] || die "--tree, --pro-tree, --local-rebuild and --pro-rebuild are for rehearsals: they need --test-keys"
	done
	[ "$IMAGES" = 1 ] || die "--no-images needs --test-keys"
	unset UPTIGHT_IMAGE_PLATFORMS
else
	case $KEY$GNUPG in *UptightKeys*) KEY="" GNUPG="" ;; esac
fi
[ -n "$PREVIOUS" ] && [ "$FIRST" = 1 ] && die "--previous and --first-release are exclusive"

need git
need python3
need gpg
need gpgv
need curl
[ -n "$FROM" ] && [ "$UPLOAD" = 0 ] || need gh "brew install gh"
GO=${GO:-}

WORK=${WORK:-$self_repo/build/release-sign/$VERSION}
case $WORK in /*) ;; *) WORK=$(pwd)/$WORK ;; esac
if [ -e "$WORK" ]; then
	[ -d "$WORK/.release-sign" ] || [ -z "$(ls -A "$WORK")" ] || die "$WORK exists and is not a release-sign work directory"
	# Worktrees are removed through git, so their repositories forget them.
	for wt in "$WORK/src/uptight" "$WORK/src/uptight-pro"; do
		[ ! -e "$wt/.git" ] || git -C "$wt" worktree remove --force "$wt" 2>/dev/null || true
	done
	chmod -R u+w "$WORK" 2>/dev/null || true
	rm -rf "$WORK"
fi
mkdir -p "$WORK/.release-sign" "$WORK/src" "$WORK/out" "$WORK/bin"
cleanup() {
	local wt
	for wt in "$WORK/src/uptight" "$WORK/src/uptight-pro"; do
		[ ! -e "$wt/.git" ] || git -C "$wt" worktree remove --force "$wt" 2>/dev/null || true
	done
	[ -z "${GPG_TMP:-}" ] || rm -rf "$GPG_TMP"
}
trap cleanup EXIT

# fetch_previous DIR: the live index, dists/stable/InRelease and the
# Packages files it names, from APT_URL. Checked by verify-index.sh.
fetch_previous() {
	local dir=$1 url=${APT_URL:-https://apt.uptight.io} rel f
	mkdir -p "$dir/dists/stable"
	local code
	code=$(curl -sSL -o "$dir/dists/stable/InRelease" -w '%{http_code}' "$url/dists/stable/InRelease") || code=000
	case $code in
	200) ;;
	404) die "$url/dists/stable/InRelease does not exist (404). If this is the very first release, run again with --first-release" ;;
	*) die "cannot fetch $url/dists/stable/InRelease (HTTP $code)" ;;
	esac
	rel=$(mktemp)
	# --output - : GnuPG 2.5 writes "--output FILE" to FILE.part.
	gpgv --keyring "$KEYRING" --output - "$dir/dists/stable/InRelease" >"$rel" 2>/dev/null ||
		{ rm -f "$rel"; die "the live InRelease does not verify with $KEYRING"; }
	awk '/^SHA256:/ { on = 1; next } /^[^ ]/ { on = 0 } on && $3 ~ /^[a-z0-9-]+\/binary-[a-z0-9]+\/Packages(\.gz|\.xz)?$/ { print $3 }' "$rel" >"$rel.list"
	while read -r f; do
		mkdir -p "$dir/dists/stable/${f%/*}"
		curl -fsSL -o "$dir/dists/stable/$f" "$url/dists/stable/$f" || rm -f "$dir/dists/stable/$f"
	done <"$rel.list"
	rm -f "$rel" "$rel.list"
}

# ---------------------------------------------------------------- 1. trees
step "1. source trees at $VERSION"
# worktree REPO DIR EXPECT: a clean, detached worktree of the tag.
worktree() {
	local src=$1 dst=$2 expect=$3 commit
	git -C "$src" rev-parse -q --verify "refs/tags/$VERSION" >/dev/null || die "$src has no tag $VERSION (git fetch --tags)"
	commit=$(git -C "$src" rev-parse "refs/tags/$VERSION^{commit}")
	[ -z "$expect" ] || [ "$commit" = "$expect" ] || die "$src: tag $VERSION is $commit, not $expect"
	if git -C "$src" cat-file -t "refs/tags/$VERSION" | grep -qx tag; then
		git -C "$src" verify-tag "$VERSION" >/dev/null 2>&1 && echo "release-sign: $src: the tag's signature verifies" >&2 ||
			echo "release-sign: note: $src: tag $VERSION is annotated but its signature does not verify here" >&2
	fi
	git -C "$src" worktree add --detach "$dst" "$commit" >/dev/null 2>&1 || die "cannot add a worktree of $src at $commit"
	[ -z "$(git -C "$dst" status --porcelain)" ] || die "$dst is not clean"
	echo "release-sign: $(basename "$src")@$VERSION = $commit" >&2
}
if [ -n "$TREE" ]; then
	T=$(cd "$TREE" && pwd)
else
	worktree "$self_repo" "$WORK/src/uptight" "$EXPECT"
	T=$WORK/src/uptight
fi
if [ -n "$PRO_TREE" ]; then
	PT=$(cd "$PRO_TREE" && pwd)
elif [ -z "$PRO_REBUILD" ]; then
	PRO_CLONE=${PRO_CLONE:-$(dirname "$self_repo")/uptight-pro}
	[ -d "$PRO_CLONE/.git" ] || [ -f "$PRO_CLONE/.git" ] || die "no uptight-pro clone at $PRO_CLONE (--pro DIR)"
	worktree "$(cd "$PRO_CLONE" && pwd)" "$WORK/src/uptight-pro" "$EXPECT_PRO"
	PT=$WORK/src/uptight-pro
else
	PT=""
fi
[ "$(sed -n 's/^VERSION=//p' "$T/Makefile")" = "$VERSION" ] || die "the Makefile at the tag is not VERSION=$VERSION"

# Keys: the test keys, or the tag's public keys and the key volume.
if [ -n "$TEST_KEYS" ]; then
	make_test_keys "$TEST_KEYS" >/dev/null
	TEST_KEYS=$(cd "$TEST_KEYS" && pwd)
	KEY=$TEST_KEYS/release.key
	GNUPG=$TEST_KEYS/gnupg
	PUB=$(tr -d '\n' <"$TEST_KEYS/release.pub")
	KEYRING=$TEST_KEYS/keyring.gpg
	echo "release-sign: TEST KEYS from $TEST_KEYS; nothing signed here is a release" >&2
else
	[ -f "$T/dist/keys/release-ed25519.pub" ] || die "no dist/keys/release-ed25519.pub at the tag"
	[ -f "$T/dist/keys/uptight-archive-keyring.gpg" ] || die "no dist/keys/uptight-archive-keyring.gpg at the tag"
	PUB=$(tr -d '\n' <"$T/dist/keys/release-ed25519.pub")
	KEYRING=$T/dist/keys/uptight-archive-keyring.gpg
	# Steps 1 to 6 run third-party build code (npm): the keys must not be
	# reachable then. They are asked for before step 7.
	if [ -e "$KEY" ] || [ -e "$GNUPG" ]; then
		die "the key volume is mounted ($KEY or $GNUPG exists). Unmount it first (hdiutil detach /Volumes/UptightKeys): the rebuild runs npm build tooling, which must never see the keys. release-sign.sh asks for the volume after every check passed"
	fi
fi
if [ -z "$FPR" ]; then
	GPG_TMP=$(mktemp -d)
	FPR=$(gpg --homedir "$GPG_TMP" --batch --with-colons --import-options show-only --import "$KEYRING" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
	[ -n "$FPR" ] || die "cannot read a key from $KEYRING"
fi

# The previous index, now: a missing one (the first release needs
# --first-release) fails before the long rebuild.
if [ "$FIRST" = 0 ] && [ -z "$PREVIOUS" ]; then
	PREVIOUS=$WORK/previous
	fetch_previous "$PREVIOUS"
fi

# The pinned Go (exactly the release's), from the tag's build-binaries.sh.
if [ -z "$GO" ]; then
	GO=$("$T/scripts/release/build-binaries.sh" --go) || die "no go1.27.1 (see scripts/release/build-binaries.sh)"
fi
export GO
(cd "$T" && GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -trimpath -o "$WORK/bin/uptight-release" ./cmd/uptight-release) ||
	die "cannot build uptight-release from the tag"
UR=$WORK/bin/uptight-release

# ---------------------------------------------------------------- 2. rebuild
step "2. local rebuild"
LOCAL=$WORK/local
PRO_LOCAL=$WORK/pro-local
copy_build() {
	mkdir -p "$2"
	cp -R "$1/." "$2/"
}
if [ -n "$LOCAL_REBUILD" ]; then
	copy_build "$LOCAL_REBUILD" "$LOCAL"
	echo "release-sign: using $LOCAL_REBUILD as the local rebuild (rehearsal)" >&2
else
	# The tag's own build scripts; the debs in docker (ubuntu:18.04, colima).
	(cd "$T" && RELEASE_PUBKEY=$PUB GO=$GO "$T/scripts/release/build-binaries.sh" -o "$LOCAL" "$VERSION")
	(cd "$T" && ARCHIVE_KEYRING=$KEYRING "$T/scripts/release/build-debs.sh" --docker -o "$WORK/debs" "$VERSION" "$LOCAL") >/dev/null
	cp "$WORK/debs"/*.deb "$LOCAL/"
fi
if [ -n "$PRO_REBUILD" ]; then
	copy_build "$PRO_REBUILD" "$PRO_LOCAL"
else
	(cd "$PT" && GO=$GO "$PT/scripts/release-build.sh" --src "$T" -o "$PRO_LOCAL" "$VERSION")
	[ -d "$WORK/debs" ] || die "the Pro debs need the Community debs of the local rebuild"
	(cd "$T" && "$T/scripts/release/pro-debs.sh" --docker "$VERSION" "$WORK/debs" "$PRO_LOCAL" "$PRO_LOCAL") >/dev/null
fi
"$VERIFY_RELEASE" scan "$LOCAL" "$PRO_LOCAL" || die "the local rebuild holds something that looks like a secret"

# ---------------------------------------------------------------- 3. download
step "3. CI's draft release"
REMOTE=$WORK/remote
mkdir -p "$REMOTE"
if [ -n "$FROM" ]; then
	cp -R "$FROM/." "$REMOTE/"
else
	gh release download "$VERSION" --repo "$REPO" --dir "$REMOTE"
fi
# Never executed: make sure nothing in it even could be by accident.
find "$REMOTE" -type f -exec chmod a-x {} +
[ -z "$(find "$REMOTE" -mindepth 1 ! -type f)" ] || die "CI's release holds something that is not a plain file"
ls "$REMOTE" >&2

# ---------------------------------------------------------------- 4. compare
step "4. compare CI's files with the local rebuild"
"$VERIFY_RELEASE" scan "$REMOTE" || die "CI's release holds something that looks like a secret"
REMOTE_PRO=$WORK/remote-pro
mkdir -p "$REMOTE_PRO"
[ -f "$REMOTE/uptight-pro-bundle-$VERSION.tar" ] || die "CI's release has no uptight-pro-bundle-$VERSION.tar"
"$VERIFY_RELEASE" untar "$REMOTE/uptight-pro-bundle-$VERSION.tar" "$REMOTE_PRO" || die "cannot unpack the Pro bundle"
find "$REMOTE_PRO" -type f -exec chmod a-x {} +
[ -z "$(find "$REMOTE_PRO" -mindepth 1 ! -type f)" ] || die "the Pro bundle holds something that is not a plain top-level file"
# --tag-tree: the Dockerfiles, templates and docker-init.sh of the tag, not
# of whatever this checkout (the script's own) has.
compare_args="--version $VERSION --local $LOCAL --remote $REMOTE --pro-local $PRO_LOCAL --repo-prefix $PREFIX --tag-tree $T"
if [ "$IMAGES" = 1 ]; then
	[ -f "$REMOTE/IMAGES" ] || die "CI's release has no IMAGES"
	"$VERIFY_RELEASE" images --images "$REMOTE/IMAGES" --out "$WORK/images" --context "$T" --repo-prefix "$PREFIX"
	compare_args="$compare_args --images-dir $WORK/images"
fi
case "$WORK$T$PREFIX" in *[[:space:]]*) die "the work directory, tree and image prefix must not hold spaces" ;; esac
# shellcheck disable=SC2086 # paths without spaces, checked above
(cd "$T" && "$VERIFY_RELEASE" compare $compare_args) || die "CI's release does not match the local rebuild: nothing was signed"

# ---------------------------------------------------------------- 5. index
step "5. the apt index"
INDEX=$WORK/index
"$VERIFY_RELEASE" untar "$REMOTE/apt-index-$VERSION.tar" "$INDEX"
for f in InRelease Release.gpg; do
	[ ! -e "$INDEX/dists/stable/$f" ] || die "CI's apt index already holds $f"
done
if [ "$FIRST" = 1 ]; then
	prev_args="--first-release"
else
	prev_args="--previous $PREVIOUS --keyring $KEYRING"
fi
# shellcheck disable=SC2086
"$VERIFY_INDEX" --index "$INDEX" --debs "main=$REMOTE" --debs "pro=$REMOTE_PRO" $prev_args ||
	die "CI's apt index does not check out: nothing was signed"

# ---------------------------------------------------------------- 6. sums
step "6. SHA256SUMS"
OUT=$WORK/out
SUMS_IMAGES=""
[ "$IMAGES" = 0 ] || SUMS_IMAGES=$REMOTE/IMAGES
# Every file was just shown equal to the rebuild; the hashes are computed
# here, never taken from CI.
if [ -n "$SUMS_IMAGES" ]; then
	"$VERIFY_RELEASE" sums --out "$OUT/SHA256SUMS" --dir "$REMOTE" --pro-dir "$REMOTE_PRO" --images "$SUMS_IMAGES"
else
	"$VERIFY_RELEASE" sums --out "$OUT/SHA256SUMS" --dir "$REMOTE" --pro-dir "$REMOTE_PRO"
fi
sed 's/^/  /' "$OUT/SHA256SUMS" >&2

# ---------------------------------------------------------------- 7. sign
step "7. sign"
# Only now, with every check passed, the keys.
if [ -z "$TEST_KEYS" ] && { [ ! -f "$KEY" ] || [ ! -d "$GNUPG" ]; }; then
	echo "release-sign: every check passed. Mount the key volume now (hdiutil attach ~/UptightKeys.dmg); waiting up to 30 minutes for $KEY and $GNUPG ..." >&2
	i=0
	while [ ! -f "$KEY" ] || [ ! -d "$GNUPG" ]; do
		i=$((i + 1))
		[ "$i" -le 360 ] || die "no key volume after 30 minutes: nothing was signed (run release-sign.sh again)"
		sleep 5
	done
fi
export GNUPGHOME=$GNUPG
gpg --batch --list-secret-keys "$FPR" >/dev/null 2>&1 || die "GNUPGHOME $GNUPG has no secret key for $FPR"
# The agents: the LOCAL rebuild's files (byte-equal to CI's, step 4).
# uptight-release runs the one built for this Mac (`version`): it is ours.
SIGN=$WORK/sign
mkdir -p "$SIGN"
n=0
for f in "$LOCAL"/uptight-agent-"$VERSION"-*; do
	case $f in *.sig) continue ;; esac
	cmp -s "$f" "$REMOTE/${f##*/}" || die "${f##*/} changed since step 4"
	cp -p "$f" "$SIGN/"
	n=$((n + 1))
done
[ "$n" -gt 0 ] || die "no agents in the local rebuild"
"$UR" sign -key "$KEY" -pub "$PUB" -version "$VERSION" "$SIGN"/uptight-agent-"$VERSION"-* >&2
for f in "$SIGN"/*.sig; do
	cp "$f" "$OUT/"
done

# The apt index: CI's Release, checked in step 5.
mkdir -p "$OUT/apt/dists/stable"
cp "$INDEX/dists/stable/Release" "$OUT/apt/dists/stable/Release"
gpg --batch --yes --local-user "$FPR" --digest-algo SHA512 --clearsign -o "$OUT/apt/dists/stable/InRelease" "$OUT/apt/dists/stable/Release"
gpg --batch --yes --local-user "$FPR" --digest-algo SHA512 --armor --detach-sign -o "$OUT/apt/dists/stable/Release.gpg" "$OUT/apt/dists/stable/Release"
rm "$OUT/apt/dists/stable/Release"
python3 -I - "$OUT/apt" "$OUT/apt-signatures-$VERSION.tar" <<'PY'
import sys, tarfile
src, out = sys.argv[1], sys.argv[2]
with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tf:
    for n in ("dists/stable/InRelease", "dists/stable/Release.gpg"):
        ti = tf.gettarinfo(src + "/" + n, arcname=n)
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        ti.mode = 0o644
        ti.mtime = 0
        with open(src + "/" + n, "rb") as f:
            tf.addfile(ti, f)
PY
rm -rf "$OUT/apt"
gpg --batch --yes --local-user "$FPR" --digest-algo SHA512 --armor --detach-sign -o "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS"

# publish.yml's own checks, on exactly what it will download.
step "7b. publish.yml's checks on the signed release"
CHECK=$WORK/check
mkdir -p "$CHECK"
cp -p "$REMOTE"/* "$CHECK/"
rm -f "$CHECK/SHA256SUMS"
cp "$OUT"/* "$CHECK/"
"$VERIFY_RELEASE" signed --version "$VERSION" --dir "$CHECK" --pro-dir "$REMOTE_PRO" --pub "$PUB" --keyring "$KEYRING" \
	--uptight-release "$UR" --plan "$WORK/plan" || die "the signed release does not pass publish.yml's checks"
echo "release-sign: signed; the files to upload are in $OUT:" >&2
ls "$OUT" >&2

# ---------------------------------------------------------------- 8, 9
if [ "$UPLOAD" = 0 ]; then
	echo "release-sign: --no-upload: stopping here" >&2
	exit 0
fi
step "8. upload the signatures to the draft release"
(cd "$OUT" && gh release upload "$VERSION" --repo "$REPO" --clobber ./*)
step "9. publish"
# From the tag: the release environment admits only tags, and publish.yml
# runs as it was reviewed for this release.
gh workflow run publish.yml --repo "$REPO" --ref "$VERSION" -f version="$VERSION"
echo "release-sign: done. Unmount the key volume (hdiutil detach /Volumes/UptightKeys), approve the publish run (environment release), then run deploy/cloudflare-pages/deploy.sh" >&2
