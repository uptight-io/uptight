#!/bin/sh
# Publishes the Uptight website and docs (site/) to Cloudflare Pages, a free
# static host. The live demo is an app and stays on Fly (deploy/fly-demo).
#
#   deploy/cloudflare-pages/deploy.sh [--release X.Y.Z] [--no-release] [--build-only DIR] [project-name]
#
# With a release (the default once dist/keys holds the real archive key),
# it also publishes, next to the site:
#   install-agent.sh, install-agent.ps1   the one-line installers, with the
#                                          release's agent SHA-256s filled in
#   uptight-archive-keyring.gpg (.asc)     the apt repository key
#   release-ed25519.pub                    the agent release keys
#   compose.yaml                           deploy/release/compose.yaml with
#                                          its images pinned by digest
# The SHA-256s come only from the release's SHA256SUMS, after gpgv checks
# its signature (SHA256SUMS.asc) with dist/keys/uptight-archive-keyring.gpg
# from this checkout. A missing gpgv or a bad signature stops the deploy.
#
# compose.yaml never follows a tag: tags on ghcr.io can be moved by any
# workflow of the repository. For each image and edition it reads the
# multi-platform index the release's tag names (<v>, <v>-pro), checks that
# it lists exactly the per-platform digests SHA256SUMS signs (nothing
# else), and pins the digest of those very bytes:
#   uptight:<v>${UPTIGHT_EDITION:-@sha256:<Community index>}${UPTIGHT_EDITION:+@sha256:<Pro index>}
# so UPTIGHT_EDITION=-pro gives uptight:<v>-pro@sha256:<Pro index>. The
# registry is read with crane when it is installed, else anonymously over
# the registry API (UPTIGHT_REGISTRY_API overrides https://<registry> for
# tests).
#
#   --release X.Y.Z   the release to fill in (default: VERSION in the Makefile)
#   --no-release      publish the site without the files above (before the
#                     first release)
#   --build-only DIR  write the site to DIR and do not deploy (for checks)
#   UPTIGHT_SUMS_DIR  a directory holding SHA256SUMS and SHA256SUMS.asc to use
#                     instead of downloading them (still checked with gpgv)
#
# First time: npx wrangler login (opens your browser). The project is
# created on the first deploy. Then, in the Cloudflare dashboard, Workers &
# Pages → <project> → Custom domains: add uptight.io and www.uptight.io.
set -eu
# Exactly this wrangler: npx runs whatever version it is given.
WRANGLER=wrangler@4.160.1
DOWNLOADS="${UPTIGHT_DOWNLOADS_URL:-https://downloads.uptight.io}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KEYRING="$ROOT/dist/keys/uptight-archive-keyring.gpg"
PUBKEYS="$ROOT/dist/keys/release-ed25519.pub"

die() {
	echo "deploy: $*" >&2
	exit 1
}

RELEASE="" NO_RELEASE=0 BUILD_ONLY="" PROJECT=uptight
while [ $# -gt 0 ]; do
	case "$1" in
	--release) RELEASE=${2:?--release needs X.Y.Z} && shift 2 ;;
	--no-release) NO_RELEASE=1 && shift ;;
	--build-only) BUILD_ONLY=${2:?--build-only needs a directory} && shift 2 ;;
	-*) die "unknown option $1" ;;
	*) PROJECT=$1 && shift ;;
	esac
done
[ -n "$RELEASE" ] || RELEASE=$(sed -n 's/^VERSION=//p' "$ROOT/Makefile")
printf '%s\n' "$RELEASE" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "release $RELEASE is not x.y.z"

# is_openpgp FILE: the file starts with an OpenPGP public-key packet (a
# placeholder in dist/keys does not).
is_openpgp() {
	[ -s "$1" ] || return 1
	case "$(od -An -tx1 -N1 "$1" | tr -d ' \n')" in
	98 | 99 | 9a | c6) return 0 ;;
	*) return 1 ;;
	esac
}

OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
cp -R "$ROOT/site/." "$OUT/"

# Stamp every page's stylesheet and script URLs with their content hash
# (site.css?v=…). Cloudflare can keep CSS and JS in browsers for hours
# whatever _headers says, while the HTML is fetched again within minutes;
# without the stamp a returning visitor gets new HTML with old CSS.
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-10; }
for f in site.css docs/docs.css docs/docs.js; do
	[ -f "$OUT/$f" ] || continue
	v=$(sha "$OUT/$f")
	b=$(printf '%s' "${f##*/}" | sed 's/\./\\./g')
	find "$OUT" -name '*.html' -exec sed -i.stamp -E "s#((href|src)=\"[^\"?]*/?$b)\"#\\1?v=$v\"#g" {} +
done
find "$OUT" -name '*.stamp' -exec rm -f {} +

if [ "$NO_RELEASE" = 0 ] && ! is_openpgp "$KEYRING"; then
	echo "dist/keys/uptight-archive-keyring.gpg is not a real key yet: publishing the site without installers"
	NO_RELEASE=1
fi

if [ "$NO_RELEASE" = 0 ]; then
	command -v gpgv >/dev/null || die "needs gpgv to check SHA256SUMS (brew install gnupg); --no-release publishes without installers"
	SUMS_DIR="$OUT/.release"
	mkdir -p "$SUMS_DIR"
	if [ -n "${UPTIGHT_SUMS_DIR:-}" ]; then
		cp "$UPTIGHT_SUMS_DIR/SHA256SUMS" "$UPTIGHT_SUMS_DIR/SHA256SUMS.asc" "$SUMS_DIR/"
	else
		for f in SHA256SUMS SHA256SUMS.asc; do
			curl -fsSL --proto '=https' -o "$SUMS_DIR/$f" "$DOWNLOADS/uptight/$RELEASE/$f" ||
				die "cannot download $DOWNLOADS/uptight/$RELEASE/$f; is $RELEASE published? (--no-release publishes without installers)"
		done
	fi
	gpgv --keyring "$KEYRING" "$SUMS_DIR/SHA256SUMS.asc" "$SUMS_DIR/SHA256SUMS" ||
		die "SHA256SUMS for $RELEASE does not verify with dist/keys/uptight-archive-keyring.gpg: NOT deploying"
	echo "SHA256SUMS for $RELEASE: good signature"
	for f in install-agent.sh install-agent.ps1; do
		"$ROOT/deploy/install/fill-release-data.sh" -version "$RELEASE" -sums "$SUMS_DIR/SHA256SUMS" \
			-keys "$PUBKEYS" -keyring "$KEYRING" "$ROOT/deploy/install/$f" "$OUT/$f"
	done
	sh -n "$OUT/install-agent.sh"
	cp "$KEYRING" "$OUT/uptight-archive-keyring.gpg"
	cp "$PUBKEYS" "$OUT/release-ed25519.pub"
	[ ! -f "$ROOT/dist/keys/uptight-archive-keyring.asc" ] || cp "$ROOT/dist/keys/uptight-archive-keyring.asc" "$OUT/"
	if [ -f "$ROOT/deploy/release/compose.yaml" ]; then
		command -v python3 >/dev/null || die "needs python3 to pin compose.yaml's images"
		python3 -I - "$SUMS_DIR/SHA256SUMS" "$RELEASE" "$ROOT/deploy/release/compose.yaml" "$OUT/compose.yaml" <<'PY' ||
import hashlib, json, os, re, subprocess, sys, urllib.error, urllib.request

sums, version, src, out = sys.argv[1:5]
PREFIX = "ghcr.io/uptight-io"
PLATS = {"linux/amd64", "linux/arm64"}
INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")

def die(m):
    sys.exit("deploy: " + m)

# The signed per-platform digests: {(repo, edition): {platform: digest}}.
signed = {}
for line in open(sums):
    m = re.fullmatch(r"([0-9a-f]{64})  image:(community|pro):(linux/[a-z0-9]+):(\S+)\n?", line)
    if m:
        h, ed, plat, repo = m.groups()
        signed.setdefault((repo, ed), {})[plat] = "sha256:" + h
want = {(PREFIX + "/" + r, e) for r in ("uptight", "uptight-web") for e in ("community", "pro")}
if set(signed) != want or any(set(v) != PLATS for v in signed.values()):
    die("SHA256SUMS does not sign both images of both editions for %s" % " and ".join(sorted(PLATS)))

def fetch(repo, tag):
    """The raw manifest a tag names."""
    ref = "%s:%s" % (repo, tag)
    try:
        return subprocess.run(["crane", "manifest", ref], check=True, stdout=subprocess.PIPE).stdout
    except FileNotFoundError:
        pass
    except subprocess.CalledProcessError:
        die("crane manifest %s failed" % ref)
    host, name = repo.split("/", 1)
    api = os.environ.get("UPTIGHT_REGISTRY_API") or "https://" + host
    url = "%s/v2/%s/manifests/%s" % (api.rstrip("/"), name, tag)
    hdrs = {"Accept": ", ".join(INDEX)}
    req = urllib.request.Request(url, headers=hdrs)
    try:
        return urllib.request.urlopen(req, timeout=30).read()
    except urllib.error.HTTPError as e:
        auth = e.headers.get("WWW-Authenticate", "")
        if e.code != 401 or not auth.lower().startswith("bearer "):
            die("%s: HTTP %d" % (url, e.code))
    p = dict(re.findall(r'(\w+)="([^"]*)"', auth))
    q = "?service=%s&scope=%s" % (p.get("service", ""), p.get("scope", "repository:%s:pull" % name))
    try:
        tok = json.load(urllib.request.urlopen(p["realm"] + q, timeout=30))
        hdrs["Authorization"] = "Bearer " + (tok.get("token") or tok["access_token"])
        return urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=30).read()
    except (KeyError, ValueError, urllib.error.URLError) as e:
        die("%s: %s (are the packages public?)" % (url, e))

pins = {}
for (repo, ed), plats in sorted(signed.items()):
    tag = version + ("-pro" if ed == "pro" else "")
    raw = fetch(repo, tag)
    try:
        idx = json.loads(raw)
    except ValueError:
        die("%s:%s is not JSON" % (repo, tag))
    ms = idx.get("manifests") if isinstance(idx, dict) else None
    if idx.get("mediaType") not in INDEX or not isinstance(ms, list):
        die("%s:%s is not a multi-platform index" % (repo, tag))
    got = {}
    for m in ms:
        pl = m.get("platform") or {}
        plat = "%s/%s" % (pl.get("os"), pl.get("architecture"))
        if plat in got or pl.get("variant") not in (None, "v8" if plat == "linux/arm64" else None):
            die("%s:%s lists %s twice or with variant %r" % (repo, tag, plat, pl.get("variant")))
        got[plat] = m.get("digest")
    if got != plats:
        die("%s:%s is not exactly the signed images: it lists %s, SHA256SUMS signs %s. NOT deploying" % (repo, tag, got, plats))
    pins[(repo, ed)] = "sha256:" + hashlib.sha256(raw).hexdigest()
    print("%s:%s = %s (the signed %s images)" % (repo, tag, pins[(repo, ed)], " and ".join(sorted(plats))))

text = open(src).read()
for anchor, name in (("uptight-image", "uptight"), ("web-image", "uptight-web")):
    repo = PREFIX + "/" + name
    # No guard against a leftover UPTIGHT_VERSION here: Compose evaluates a
    # nested ${X:?...} even when the outer ${UPTIGHT_VERSION:+...} is unset,
    # so any such guard breaks every plain "docker compose up". The
    # published file simply ignores UPTIGHT_VERSION.
    line = ("x-%s: &%s ${UPTIGHT_REGISTRY:-%s}/%s:%s${UPTIGHT_EDITION:-@%s}${UPTIGHT_EDITION:+@%s}"
            % (anchor, anchor, PREFIX, name, version, pins[(repo, "community")], pins[(repo, "pro")]))
    text, n = re.subn(r"(?m)^x-%s: &%s .*$" % (re.escape(anchor), re.escape(anchor)), lambda _: line, text)
    if n != 1:
        die("deploy/release/compose.yaml has no single x-...: &%s line" % anchor)
open(out, "w").write(text)
PY
			die "compose.yaml's images could not be pinned to the signed digests: NOT deploying"
	fi
	rm -rf "$SUMS_DIR"
	echo "Installers filled in for $RELEASE"
fi

if [ -n "$BUILD_ONLY" ]; then
	mkdir -p "$BUILD_ONLY"
	cp -R "$OUT/." "$BUILD_ONLY/"
	echo "Site written to $BUILD_ONLY (not deployed)"
	exit 0
fi

# Use a Node install under ~/.local when npx is not on the PATH.
if ! command -v npx >/dev/null; then
	for d in "$HOME"/.local/node-*/bin; do [ -x "$d/npx" ] && PATH="$d:$PATH"; done
fi
command -v npx >/dev/null || die "needs Node.js (npx)"
cd "$ROOT"
npx --yes "$WRANGLER" pages deploy "$OUT" --project-name "$PROJECT" --branch main --commit-dirty=true
echo "Website: https://$PROJECT.pages.dev"
