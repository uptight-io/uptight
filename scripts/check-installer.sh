#!/bin/sh
# Checks the one-line agent installers (deploy/install), the Windows
# installer they share code with (deploy/windows/install.ps1) and the site
# deploy that fills them in (deploy/cloudflare-pages/deploy.sh).
#
#   scripts/check-installer.sh            static checks, then the container tests
#   scripts/check-installer.sh --static   static checks only (no Docker, no Go)
#
# Static: sh -n, shellcheck (local, or the koalaman/shellcheck image), the
# service files and the PowerShell function copied into the installers
# match their sources, and fill-release-data.sh fills complete releases and
# refuses incomplete ones.
#
# Containers (Docker, honouring DOCKER_HOST, and Go): builds two test agent
# releases signed with a throwaway Ed25519 key, a test apt repository and a
# SHA256SUMS signed with a throwaway GPG key, and serves them from a local
# container. Then:
#   - deploy.sh --build-only fills the installers (and refuses a tampered
#     SHA256SUMS);
#   - the filled installer, piped into sh as with curl | sh, in --dry-run on
#     Ubuntu 18.04 and 24.04, Debian 12, Rocky 9 and Alpine;
#   - real installs in systemd containers: apt on Ubuntu 24.04, the binary
#     on Rocky 9, a non-embedded version through its signature, and a
#     tampered binary, a tampered signature and a signature by another key,
#     each of which must be refused;
#   - PSScriptAnalyzer and a parse of the PowerShell installers.
# Nothing is published and no real key is used.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
STATIC_ONLY=0
[ "${1:-}" = --static ] && STATIC_ONLY=1

SH_INSTALLER=deploy/install/install-agent.sh
PS_INSTALLER=deploy/install/install-agent.ps1
FILL=deploy/install/fill-release-data.sh
SHELLCHECK_IMAGE=koalaman/shellcheck:v0.10.0
# PowerShell images are single-architecture.
PWSH_IMAGE_amd64=mcr.microsoft.com/powershell:7.4-ubuntu-22.04
PWSH_IMAGE_arm64=mcr.microsoft.com/powershell:7.4-azurelinux-3.0-arm64
PSSA_VERSION=1.23.0

fail() {
	echo "FAIL: $*" >&2
	exit 1
}
ok() { echo "ok: $*"; }

T=$(mktemp -d)
NET=""
CONTAINERS=""
cleanup() {
	for c in $CONTAINERS; do docker rm -f "$c" >/dev/null 2>&1 || true; done
	[ -z "$NET" ] || docker network rm "$NET" >/dev/null 2>&1 || true
	rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---- static checks ----------------------------------------------------

for f in "$SH_INSTALLER" "$FILL" deploy/cloudflare-pages/deploy.sh scripts/check-installer.sh; do
	sh -n "$f" || fail "$f: syntax"
done
ok "sh -n"

if command -v shellcheck >/dev/null; then
	shellcheck "$SH_INSTALLER" "$FILL" deploy/cloudflare-pages/deploy.sh scripts/check-installer.sh
	ok shellcheck
elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then
	docker run --rm -v "$ROOT:/mnt:ro" -w /mnt "$SHELLCHECK_IMAGE" \
		"$SH_INSTALLER" "$FILL" deploy/cloudflare-pages/deploy.sh scripts/check-installer.sh
	ok "shellcheck ($SHELLCHECK_IMAGE)"
else
	echo "skip: shellcheck (neither shellcheck nor Docker)"
fi

# heredoc FILE TERMINATOR: the body of the heredoc ending in TERMINATOR.
heredoc() {
	awk -v t="$2" 'index($0, "<<\047" t "\047") { f = 1; next } $0 == t { f = 0 } f' "$1"
}
for pair in deploy/uptight-agent.service:UPTIGHT_UNIT deploy/macos/com.uptight.agent.plist:UPTIGHT_PLIST \
	deploy/freebsd/uptight_agent:UPTIGHT_RCD; do
	heredoc "$SH_INSTALLER" "${pair#*:}" >"$T/heredoc"
	[ -s "$T/heredoc" ] || fail "$SH_INSTALLER has no ${pair#*:} heredoc"
	diff -u "${pair%%:*}" "$T/heredoc" || fail "$SH_INSTALLER: its copy of ${pair%%:*} differs; copy the file into the heredoc"
done
ok "install-agent.sh service files match deploy/"

ps_shared() { sed -n '/^# BEGIN Install-UptightAgent$/,/^# END Install-UptightAgent$/p' "$1"; }
ps_shared deploy/windows/install.ps1 >"$T/a.ps1"
ps_shared "$PS_INSTALLER" >"$T/b.ps1"
[ -s "$T/a.ps1" ] || fail "deploy/windows/install.ps1 has no Install-UptightAgent block"
diff -u "$T/a.ps1" "$T/b.ps1" || fail "$PS_INSTALLER: Install-UptightAgent differs from deploy/windows/install.ps1's; copy it"
ok "install-agent.ps1 shares Install-UptightAgent with deploy/windows/install.ps1"

# fake_sums VERSION [SKIP]: a SHA256SUMS for VERSION with made-up hashes,
# without the build named SKIP.
fake_sums() {
	for p in linux-amd64 linux-arm64 linux-arm linux-386 darwin-amd64 darwin-arm64 \
		freebsd-amd64 freebsd-arm64 windows-amd64.exe windows-arm64.exe; do
		[ "$p" != "${2:-}" ] || continue
		h=$(printf '%s' "$1$p" | openssl dgst -sha256 -r | cut -d' ' -f1)
		echo "$h  uptight-agent-$1-$p"
	done
	echo "0000000000000000000000000000000000000000000000000000000000000000  uptight-1.2.3-linux-amd64.tar.gz"
	echo "1111111111111111111111111111111111111111111111111111111111111111  ghcr.io/uptight-io/uptight@sha256"
}
fake_sums 9.8.7 >"$T/SUMS"
k1=$(openssl rand -base64 32)
k2=$(openssl rand -base64 32)
echo "$k1,$k2" >"$T/keys.txt"
echo "$k1,not-a-key" >"$T/keys.bad"
printf '\231fake keyring bytes' >"$T/keyring.gpg"
fill() { "$FILL" -version 9.8.7 -sums "$1" -keys "$2" -keyring "$T/keyring.gpg" "$3" "$4"; }
fill "$T/SUMS" "$T/keys.txt" "$SH_INSTALLER" "$T/filled.sh"
fill "$T/SUMS" "$T/keys.txt" "$PS_INSTALLER" "$T/filled.ps1"
sh -n "$T/filled.sh"
want=$(grep -- '-linux-arm64$' "$T/SUMS" | cut -c1-64)
grep -q "^SHA256_linux_arm64=\"$want\"$" "$T/filled.sh" || fail "filled install-agent.sh lacks the linux/arm64 hash"
grep -q '^RELEASE_VERSION="9.8.7"$' "$T/filled.sh" || fail "filled install-agent.sh lacks the version"
grep -q "^KEYRING_B64=\"$(base64 <"$T/keyring.gpg" | tr -d '\n')\"$" "$T/filled.sh" || fail "filled install-agent.sh lacks the keyring"
want=$(grep -- '-windows-arm64.exe$' "$T/SUMS" | cut -c1-64)
grep -q "^  'arm64' = '$want'$" "$T/filled.ps1" || fail "filled install-agent.ps1 lacks the windows/arm64 hash"
[ "$(grep -Ec '^# (BEGIN|END) RELEASE DATA$' "$T/filled.sh")" = 2 ] || fail "filled install-agent.sh: RELEASE DATA markers"
fake_sums 9.8.7 freebsd-arm64 >"$T/SUMS.short"
if fill "$T/SUMS.short" "$T/keys.txt" "$SH_INSTALLER" "$T/x.sh" 2>/dev/null; then fail "fill accepted a SHA256SUMS missing freebsd/arm64"; fi
{ cat "$T/SUMS" && echo "2222222222222222222222222222222222222222222222222222222222222222  uptight-agent-9.8.7-linux-arm"; } >"$T/SUMS.dup"
if fill "$T/SUMS.dup" "$T/keys.txt" "$SH_INSTALLER" "$T/x.sh" 2>/dev/null; then fail "fill accepted two hashes for linux/arm"; fi
if fill "$T/SUMS" "$T/keys.bad" "$SH_INSTALLER" "$T/x.sh" 2>/dev/null; then fail "fill accepted malformed release keys"; fi
ok "fill-release-data.sh fills complete releases and refuses incomplete ones"

# The filled installer's dry run on this machine.
case "$(uname -s)" in
Linux | Darwin | FreeBSD)
	UPTIGHT_ENROLLMENT_TOKEN=0123456789abcdef0123 sh "$T/filled.sh" --dry-run --method binary \
		--central https://central.example.com --tags role=web >"$T/out" 2>&1 || { cat "$T/out" && fail "dry run on this machine"; }
	grep -q 'check its SHA-256 is [0-9a-f]\{64\}' "$T/out" || { cat "$T/out" && fail "the dry run does not check the embedded SHA-256"; }
	if grep -q 0123456789abcdef0123 "$T/out"; then fail "the dry run printed the enrollment token"; fi
	ok "dry run on this machine"
	;;
esac

[ "$STATIC_ONLY" = 0 ] || exit 0

# ---- container tests ----------------------------------------------------

if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
	fail "the container tests need Docker (--static skips them)"
fi
command -v go >/dev/null || fail "the container tests need Go (--static skips them)"
case "$(docker info -f '{{.Architecture}}')" in
x86_64 | amd64) A=amd64 ;;
aarch64 | arm64) A=arm64 ;;
*) fail "unsupported Docker architecture" ;;
esac
V1=0.0.1 V2=0.0.2
TOKEN=0123456789abcdef0123
ID=uptight-check-$$
NET=$ID
docker network create "$NET" >/dev/null

# Two test releases, signed with a throwaway key; a second throwaway key
# signs the "wrong key" copy.
SRV=$T/srv
mkdir -p "$SRV/dl/$V1" "$SRV/dl/$V2" "$SRV/bad/$V1" "$SRV/bad/$V2" "$SRV/badkey/$V2" "$SRV/sums" "$T/keys"
PUB=$(go run ./cmd/uptight-release keygen -out "$T/keys/release.key" | grep -E '^[A-Za-z0-9+/]{43}=$' | tail -1)
go run ./cmd/uptight-release keygen -out "$T/keys/other.key" >/dev/null
[ -n "$PUB" ] || fail "uptight-release keygen printed no public key"
for v in $V1 $V2; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$A go build -trimpath \
		-ldflags "-s -w -X main.Version=$v -X uptight.io/uptight/internal/agent/selfupdate.ReleaseKey=$PUB" \
		-o "$SRV/dl/$v/uptight-agent-$v-linux-$A" ./cmd/uptight-agent
done
go run ./cmd/uptight-release sign -key "$T/keys/release.key" -pub "$PUB" -version $V2 "$SRV/dl/$V2/uptight-agent-$V2-linux-$A" >/dev/null
# Tampered: one byte appended (V2 keeps its genuine .sig).
for v in $V1 $V2; do
	{ cat "$SRV/dl/$v/uptight-agent-$v-linux-$A" && printf x; } >"$SRV/bad/$v/uptight-agent-$v-linux-$A"
done
cp "$SRV/dl/$V2/uptight-agent-$V2-linux-$A.sig" "$SRV/bad/$V2/"
cp "$SRV/dl/$V2/uptight-agent-$V2-linux-$A" "$SRV/badkey/$V2/"
go run ./cmd/uptight-release sign -key "$T/keys/other.key" -version $V2 "$SRV/badkey/$V2/uptight-agent-$V2-linux-$A" >/dev/null
# SHA256SUMS for V1: the real hash for this architecture, made-up ones for the rest.
{
	fake_sums $V1 "linux-$A"
	h=$(openssl dgst -sha256 -r "$SRV/dl/$V1/uptight-agent-$V1-linux-$A" | cut -d' ' -f1)
	echo "$h  uptight-agent-$V1-linux-$A"
} >"$SRV/sums/SHA256SUMS"
# The images: made-up per-platform digests in SHA256SUMS, and the
# multi-platform indexes their tags name, served as a registry's
# /v2/<name>/manifests/<tag> (and a copy whose Pro index lists one more,
# unsigned, platform). deploy.sh must pin the indexes' digests.
python3 -I - "$SRV" "$V1" >>"$SRV/sums/SHA256SUMS" 2>"$T/index-digests" <<'PY'
import hashlib, json, os, sys
srv, v = sys.argv[1], sys.argv[2]
for repo in ("uptight", "uptight-web"):
    for ed in ("community", "pro"):
        ms = []
        for arch in ("amd64", "arm64"):
            h = hashlib.sha256(("%s %s %s" % (repo, ed, arch)).encode()).hexdigest()
            print("%s  image:%s:linux/%s:ghcr.io/uptight-io/%s" % (h, ed, arch, repo))
            pl = {"architecture": arch, "os": "linux"}
            if arch == "arm64":
                pl["variant"] = "v8"
            ms.append({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + h, "size": 1000, "platform": pl})
        tag = v + ("-pro" if ed == "pro" else "")
        for top, extra in (("", False), ("bad-registry/", ed == "pro")):
            m = list(ms)
            if extra:
                m.append(dict(ms[0], digest="sha256:" + "1" * 64, platform={"architecture": "riscv64", "os": "linux"}))
            raw = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": m}).encode()
            d = os.path.join(srv, top + "v2/uptight-io", repo, "manifests")
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, tag), "wb").write(raw)
            if not top:
                sys.stderr.write("%s %s sha256:%s\n" % (repo, ed, hashlib.sha256(raw).hexdigest()))
PY
case $A in amd64) DEBARCH=amd64 ;; arm64) DEBARCH=arm64 ;; esac

# A mini checkout for deploy.sh: its own dist/keys, filled in the server.
mkdir -p "$T/repo/dist/keys"
cp -R site deploy Makefile "$T/repo/"
echo "$PUB" >"$T/repo/dist/keys/release-ed25519.pub"

cat >"$T/srv-setup.sh" <<EOF
set -eu
export DEBIAN_FRONTEND=noninteractive GNUPGHOME=/root/gnupg
apt-get update -qq && apt-get install -y -qq --no-install-recommends gnupg apt-utils dpkg-dev python3 >/dev/null
mkdir -m 0700 \$GNUPGHOME
gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key 'Uptight Test Archive <test@example.invalid>' ed25519 sign never
gpg --export >/srv/keyring.gpg
cp /srv/keyring.gpg /repo/dist/keys/uptight-archive-keyring.gpg
# A test uptight-agent package holding the $V1 agent.
P=/build/pkg
mkdir -p \$P/DEBIAN \$P/usr/bin \$P/lib/systemd/system
cp /srv/dl/$V1/uptight-agent-$V1-linux-$A \$P/usr/bin/uptight-agent
chmod 0755 \$P/usr/bin/uptight-agent
printf 'Package: uptight-agent\nVersion: $V1-0uptight1\nArchitecture: $DEBARCH\nMaintainer: Test <test@example.invalid>\nDescription: test package for scripts/check-installer.sh\n' >\$P/DEBIAN/control
printf '[Unit]\nDescription=test\n[Service]\nExecStart=/usr/bin/uptight-agent run -c /etc/uptight/agent.yaml\nRestart=always\nRestartSec=5\n[Install]\nWantedBy=multi-user.target\n' >\$P/lib/systemd/system/uptight-agent.service
mkdir -p /srv/apt/pool/main/u/uptight-agent /srv/apt/dists/stable/main/binary-$DEBARCH
dpkg-deb --root-owner-group -Zgzip -b \$P /srv/apt/pool/main/u/uptight-agent/uptight-agent_$V1-0uptight1_$DEBARCH.deb >/dev/null
cd /srv/apt
apt-ftparchive packages pool/main >dists/stable/main/binary-$DEBARCH/Packages
gzip -k dists/stable/main/binary-$DEBARCH/Packages
apt-ftparchive -o APT::FTPArchive::Release::Origin=Uptight -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=stable -o APT::FTPArchive::Release::Components=main \
  -o APT::FTPArchive::Release::Architectures=$DEBARCH release dists/stable >/tmp/Release
mv /tmp/Release dists/stable/Release
gpg --batch --quiet --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --batch --quiet --armor --detach-sign -o /srv/sums/SHA256SUMS.asc /srv/sums/SHA256SUMS
# The same repository signed with another key.
cp -R /srv/apt /srv/apt-badsig
export GNUPGHOME=/root/gnupg-other
mkdir -m 0700 \$GNUPGHOME
gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key 'Someone Else <other@example.invalid>' ed25519 sign never
gpg --batch --quiet --yes --clearsign -o /srv/apt-badsig/dists/stable/InRelease /srv/apt-badsig/dists/stable/Release
EOF

SRVC=$ID-srv
CONTAINERS="$CONTAINERS $SRVC"
docker create --name "$SRVC" --network "$NET" --network-alias srv debian:12 sleep infinity >/dev/null
docker cp "$SRV/." "$SRVC:/srv"
docker cp "$T/repo" "$SRVC:/repo"
docker cp "$T/srv-setup.sh" "$SRVC:/srv-setup.sh"
docker start "$SRVC" >/dev/null
docker exec "$SRVC" sh /srv-setup.sh || fail "test server setup"
docker exec -d "$SRVC" python3 -m http.server 8000 -d /srv
i=0
until docker exec "$SRVC" python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8000/")' 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 30 ] || fail "the test server did not start"
	sleep 1
done
ok "test server: releases $V1 and $V2 (linux/$A), apt repository, signed SHA256SUMS"

# deploy.sh fills the installers from the GPG-checked SHA256SUMS.
docker exec -e UPTIGHT_SUMS_DIR=/srv/sums -e UPTIGHT_REGISTRY_API=http://127.0.0.1:8000 "$SRVC" sh /repo/deploy/cloudflare-pages/deploy.sh \
	--release $V1 --build-only /out >"$T/out" 2>&1 || { cat "$T/out" && fail "deploy.sh --build-only"; }
grep -q 'good signature' "$T/out" || fail "deploy.sh did not report the signature check"
docker cp "$SRVC:/out/install-agent.sh" "$T/install-agent.sh"
docker cp "$SRVC:/out/install-agent.ps1" "$T/install-agent.ps1"
docker exec "$SRVC" cmp -s /out/uptight-archive-keyring.gpg /srv/keyring.gpg || fail "deploy.sh did not publish the keyring"
grep -q "^RELEASE_VERSION=\"$V1\"$" "$T/install-agent.sh" || fail "deploy.sh did not fill install-agent.sh"
if [ -f deploy/release/compose.yaml ]; then
	docker cp "$SRVC:/out/compose.yaml" "$T/compose.yaml"
	for k in uptight uptight-web; do
		c=$(awk -v k="$k" '$1 == k && $2 == "community" { print $3 }' "$T/index-digests")
		p=$(awk -v k="$k" '$1 == k && $2 == "pro" { print $3 }' "$T/index-digests")
		# shellcheck disable=SC2016 # literal ${UPTIGHT_EDITION...}
		grep -qF "/$k:$V1\${UPTIGHT_EDITION:-@$c}\${UPTIGHT_EDITION:+@$p}" "$T/compose.yaml" ||
			fail "deploy.sh did not pin $k to the signed indexes ($c, $p)"
	done
	! grep -q 'UPTIGHT_VERSION:-' "$T/compose.yaml" || fail "the published compose.yaml still follows a tag"
	# Compose itself must accept the published file with no .env at all
	# (a nested ${X:?} guard once broke every plain "docker compose up"),
	# and with the Pro edition and a leftover UPTIGHT_VERSION.
	if docker compose version >/dev/null 2>&1; then
		for envs in "" "UPTIGHT_EDITION=-pro" "UPTIGHT_VERSION=0.1"; do
			# shellcheck disable=SC2086 # $envs is one VAR=value or nothing
			imgs=$(cd "$T" && env -i PATH="$PATH" HOME="$HOME" DOCKER_HOST="${DOCKER_HOST:-}" $envs docker compose -f compose.yaml config --images 2>&1) ||
				{ echo "$imgs" && fail "docker compose rejects the published compose.yaml (${envs:-no .env})"; }
			want=$V1; [ "$envs" != "UPTIGHT_EDITION=-pro" ] || want=$V1-pro
			echo "$imgs" | grep -q "/uptight:$want@sha256:" || { echo "$imgs" && fail "compose.yaml (${envs:-no .env}) does not resolve uptight:$want by digest"; }
		done
		ok "docker compose accepts the published compose.yaml: no .env, Pro, a leftover UPTIGHT_VERSION"
	else
		echo "skip: no docker compose here to check the published compose.yaml (CI has it)"
	fi
	docker exec -e UPTIGHT_SUMS_DIR=/srv/sums -e UPTIGHT_REGISTRY_API=http://127.0.0.1:8000/bad-registry "$SRVC" \
		sh /repo/deploy/cloudflare-pages/deploy.sh --release $V1 --build-only /out-badindex >"$T/out" 2>&1 &&
		fail "deploy.sh pinned an index holding an unsigned platform"
	grep -q 'NOT deploying' "$T/out" || { cat "$T/out" && fail "deploy.sh: unexpected failure for an index with an unsigned platform"; }
	ok "deploy.sh pins compose.yaml's images to the signed digests, and refuses an index with more"
fi
docker exec "$SRVC" cmp -s /out/release-ed25519.pub /repo/dist/keys/release-ed25519.pub || fail "deploy.sh did not publish the release keys"
ok "deploy.sh fills the installers after gpgv"
docker exec "$SRVC" sh -c 'mkdir -p /bad && cp /srv/sums/* /bad/ && echo "$(printf %064d 0)  uptight-agent-x" >>/bad/SHA256SUMS'
if docker exec -e UPTIGHT_SUMS_DIR=/bad "$SRVC" sh /repo/deploy/cloudflare-pages/deploy.sh \
	--release $V1 --build-only /out2 >"$T/out" 2>&1; then
	fail "deploy.sh accepted a tampered SHA256SUMS"
fi
grep -q 'NOT deploying' "$T/out" || { cat "$T/out" && fail "deploy.sh: unexpected failure for a tampered SHA256SUMS"; }
docker exec "$SRVC" test ! -e /out2/install-agent.sh || fail "deploy.sh wrote installers from a tampered SHA256SUMS"
ok "deploy.sh refuses a tampered SHA256SUMS"
docker exec "$SRVC" sh -c 'echo placeholder >/repo/dist/keys/uptight-archive-keyring.gpg'
docker exec "$SRVC" sh /repo/deploy/cloudflare-pages/deploy.sh --build-only /out3 >"$T/out" 2>&1 || { cat "$T/out" && fail "deploy.sh without a key"; }
docker exec "$SRVC" test ! -e /out3/install-agent.sh || fail "deploy.sh published installers without a real key"
docker exec "$SRVC" test -s /out3/index.html || fail "deploy.sh without a key published no site"
docker exec "$SRVC" sh -c 'grep -q "href=\"site.css?v=[0-9a-f]\{10\}\"" /out3/index.html && grep -q "src=\"docs.js?v=[0-9a-f]\{10\}\"" /out3/docs/index.html && ! grep -rqE "(site|docs)\.(css|js)\"" /out3 && ! find /out3 -name "*.stamp" | grep -q .' ||
	fail "deploy.sh did not stamp every stylesheet and script URL with its hash"
ok "deploy.sh without a real key publishes the site only, asset URLs stamped"

# Dry runs, the installer piped into sh as with curl | sh.
for img in ubuntu:18.04 ubuntu:24.04 debian:12 rockylinux/rockylinux:9 alpine:3; do
	case $img in ubuntu* | debian*) want=apt ;; *) want=binary ;; esac
	docker run --rm -i -e UPTIGHT_ENROLLMENT_TOKEN=$TOKEN "$img" sh -s -- --dry-run \
		--central https://central.example.com --tags role=web <"$T/install-agent.sh" >"$T/out" 2>&1 ||
		{ cat "$T/out" && fail "dry run on $img"; }
	grep -q "method: $want, version: $V1" "$T/out" || { cat "$T/out" && fail "dry run on $img: want method $want"; }
	if grep -q $TOKEN "$T/out"; then fail "dry run on $img printed the token"; fi
	if [ $want = binary ]; then
		grep -q 'check its SHA-256 is [0-9a-f]\{64\}' "$T/out" || { cat "$T/out" && fail "dry run on $img: no SHA-256 check"; }
	fi
done
ok "dry runs: Ubuntu 18.04 and 24.04, Debian 12 (apt); Rocky 9, Alpine (binary)"

# Without systemd a real run stops before changing anything.
if docker run --rm -i -e UPTIGHT_ENROLLMENT_TOKEN=$TOKEN rockylinux/rockylinux:9 sh -s -- \
	--central https://central.example.com <"$T/install-agent.sh" >"$T/out" 2>&1; then
	fail "installed without systemd"
fi
grep -q 'not running systemd' "$T/out" || { cat "$T/out" && fail "no-systemd: unexpected error"; }
ok "a host without systemd is refused"

# systemd containers.
for base in ubuntu:24.04 debian:12; do
	docker build -q -t "uptight-check-${base%%:*}-systemd" - >/dev/null 2>"$T/build.err" <<EOF || { cat "$T/build.err" && fail "building the $base systemd image"; }
FROM $base
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv ca-certificates curl openssl >/dev/null && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
done
docker build -q -t uptight-check-rocky-systemd - >/dev/null 2>>"$T/build.err" <<'EOF' || { cat "$T/build.err" && fail "building the Rocky systemd image"; }
FROM rockylinux/rockylinux:9
RUN dnf -y -q install systemd openssl && dnf clean all
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
EOF
# boot NAME IMAGE: starts a systemd container and waits for it.
boot() {
	CONTAINERS="$CONTAINERS $1"
	docker run -d --name "$1" --network "$NET" --privileged --cgroupns=host \
		-v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock "$2" >/dev/null
	i=0
	until docker exec "$1" sh -c 'systemctl is-system-running 2>/dev/null | grep -Eq "running|degraded"'; do
		i=$((i + 1))
		[ $i -lt 60 ] || fail "$2 did not boot systemd"
		sleep 1
	done
}
# inst CONTAINER ARGS...: the installer as with curl | sh, as root.
inst() {
	_c=$1
	shift
	docker exec -i -e UPTIGHT_ENROLLMENT_TOKEN=$TOKEN "$_c" sh -s -- "$@" <"$T/install-agent.sh" >"$T/out" 2>&1
}
in_c() { docker exec "$@"; }

D=$ID-debian
boot "$D" uptight-check-debian-systemd
inst "$D" --central http://srv:8000 --insecure-http --apt-url http://srv:8000/apt ||
	{ cat "$T/out" && fail "apt install on Debian 12"; }
# shellcheck disable=SC2016 # dpkg-query formats
[ "$(in_c "$D" dpkg-query -W -f='${Version}' uptight-agent)" = "$V1-0uptight1" ] || fail "Debian apt: wrong package version"
ok "Debian 12: apt install of uptight-agent=$V1-0uptight1 through the signed test repository"

U=$ID-ubuntu
boot "$U" uptight-check-ubuntu-systemd
if inst "$U" --central http://srv:8000 --insecure-http --apt-url http://srv:8000/apt-badsig; then
	fail "installed from a repository signed with another key"
fi
# shellcheck disable=SC2016
[ "$(in_c "$U" dpkg-query -W -f='${db:Status-Status}' uptight-agent 2>/dev/null || true)" != installed ] ||
	fail "a package from a repository signed with another key was installed"
in_c "$U" test ! -e /etc/uptight/agent.yaml || fail "a refused apt install left agent.yaml"
ok "Ubuntu 24.04: a repository signed with another key is refused, agent.yaml not written"
inst "$U" --central http://srv:8000 --insecure-http --tags role=web --apt-url http://srv:8000/apt ||
	{ cat "$T/out" && fail "apt install on Ubuntu 24.04"; }
# shellcheck disable=SC2016 # dpkg-query formats
[ "$(in_c "$U" dpkg-query -W -f='${Version}' uptight-agent)" = "$V1-0uptight1" ] || fail "apt: wrong package version"
[ "$(in_c "$U" stat -c %a /etc/uptight/agent.yaml)" = 600 ] || fail "apt: agent.yaml is not 0600"
in_c "$U" grep -qx 'central_url: "http://srv:8000"' /etc/uptight/agent.yaml || fail "apt: agent.yaml central_url"
in_c "$U" grep -qx "enrollment_token: \"$TOKEN\"" /etc/uptight/agent.yaml || fail "apt: agent.yaml token"
in_c "$U" grep -qx '  "role": "web"' /etc/uptight/agent.yaml || fail "apt: agent.yaml tags"
[ "$(in_c "$U" sha256sum /usr/share/keyrings/uptight-archive-keyring.gpg | cut -c1-64)" = "$(docker exec "$SRVC" sha256sum /srv/keyring.gpg | cut -c1-64)" ] ||
	fail "apt: the keyring is not the embedded one"
in_c "$U" systemctl is-enabled uptight-agent >/dev/null || fail "apt: uptight-agent is not enabled"
ok "Ubuntu 24.04: apt install of uptight-agent=$V1-0uptight1 through the signed test repository"
if inst "$U" --method binary; then fail "binary method over an installed package"; fi
grep -q 'package is installed' "$T/out" || { cat "$T/out" && fail "binary over package: unexpected error"; }
inst "$U" --apt-url http://srv:8000/apt || { cat "$T/out" && fail "apt re-run"; }
in_c "$U" grep -qx 'central_url: "http://srv:8000"' /etc/uptight/agent.yaml || fail "apt re-run changed agent.yaml"
inst "$U" --uninstall || { cat "$T/out" && fail "apt uninstall"; }
# shellcheck disable=SC2016
[ "$(in_c "$U" dpkg-query -W -f='${db:Status-Status}' uptight-agent 2>/dev/null || true)" != installed ] || fail "apt uninstall left the package"
ok "Ubuntu 24.04: re-run keeps agent.yaml; --method binary over the package refused; --uninstall"

R=$ID-rocky
boot "$R" uptight-check-rocky-systemd
dl="--upgrade-url http://srv:8000/dl --insecure-http"
bad="--upgrade-url http://srv:8000/bad --insecure-http"
good_sha=$(openssl dgst -sha256 -r "$SRV/dl/$V1/uptight-agent-$V1-linux-$A" | cut -d' ' -f1)
# shellcheck disable=SC2086 # $bad and $dl are option lists
{
	if inst "$R" --central http://srv:8000 $bad; then fail "Rocky: installed a tampered $V1 binary"; fi
	grep -q 'REFUSING' "$T/out" || { cat "$T/out" && fail "Rocky tampered: unexpected error"; }
	in_c "$R" test ! -e /usr/local/bin/uptight-agent || fail "Rocky: a tampered binary reached /usr/local/bin"
	in_c "$R" test ! -e /etc/uptight/agent.yaml || fail "Rocky: agent.yaml written before the check"
	ok "Rocky 9: a tampered binary is refused, nothing installed"

	inst "$R" --central http://srv:8000 $dl || { cat "$T/out" && fail "Rocky: binary install"; }
	[ "$(in_c "$R" sha256sum /usr/local/bin/uptight-agent | cut -c1-64)" = "$good_sha" ] || fail "Rocky: installed binary differs"
	in_c "$R" /usr/local/bin/uptight-agent version | grep -q "$V1" || fail "Rocky: installed agent is not $V1"
	in_c "$R" systemctl is-enabled uptight-agent >/dev/null || fail "Rocky: uptight-agent not enabled"
	[ "$(in_c "$R" sha256sum /etc/systemd/system/uptight-agent.service | cut -c1-64)" = "$(openssl dgst -sha256 -r deploy/uptight-agent.service | cut -c1-64)" ] ||
		fail "Rocky: the installed unit differs from deploy/uptight-agent.service"
	in_c "$R" grep -qx 'upgrade_url: "http://srv:8000/dl"' /etc/uptight/agent.yaml || fail "Rocky: upgrade_url"
	ok "Rocky 9: binary install of $V1 (SHA-256 checked), unit enabled"

	if inst "$R" --version $V2 $bad; then fail "Rocky: installed $V2 with a tampered binary"; fi
	grep -q 'REFUSING' "$T/out" || { cat "$T/out" && fail "Rocky tampered $V2: unexpected error"; }
	if inst "$R" --version $V2 --upgrade-url http://srv:8000/badkey --insecure-http; then fail "Rocky: installed $V2 signed by another key"; fi
	grep -q 'does not verify' "$T/out" || { cat "$T/out" && fail "Rocky other key: unexpected error"; }
	[ "$(in_c "$R" sha256sum /usr/local/bin/uptight-agent | cut -c1-64)" = "$good_sha" ] || fail "Rocky: a refused install changed the binary"
	ok "Rocky 9: $V2 with a tampered binary or another key's signature is refused; $V1 untouched"

	inst "$R" --version $V2 $dl || { cat "$T/out" && fail "Rocky: signed $V2"; }
	grep -q 'Signature verified' "$T/out" || fail "Rocky: $V2 signature not reported"
	in_c "$R" /usr/local/bin/uptight-agent version | grep -q "$V2" || fail "Rocky: agent is not $V2"
	in_c "$R" grep -qx 'upgrade_url: "http://srv:8000/dl"' /etc/uptight/agent.yaml || fail "Rocky: re-run changed agent.yaml"
	ok "Rocky 9: $V2 (not embedded) installed after its Ed25519 signature verified with openssl; agent.yaml kept"

	inst "$R" --uninstall || { cat "$T/out" && fail "Rocky uninstall"; }
	in_c "$R" test ! -e /usr/local/bin/uptight-agent || fail "Rocky: uninstall left the binary"
	in_c "$R" test -e /etc/uptight/agent.yaml || fail "Rocky: uninstall removed agent.yaml"
	ok "Rocky 9: --uninstall keeps agent.yaml"
}

# The Ansible play, run on the host itself, against the test repository.
AN=$ID-ansible
boot "$AN" uptight-check-debian-systemd
docker cp "$SRVC:/srv/keyring.gpg" "$T/keyring-test.gpg"
docker cp "$T/keyring-test.gpg" "$AN:/tmp/keyring.gpg"
in_c "$AN" mkdir -p /play/deploy
docker cp deploy/. "$AN:/play/deploy"
in_c "$AN" sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ansible-core python3-apt >/dev/null' ||
	fail "installing ansible-core"
printf '[uptight_agents]\nlocalhost ansible_connection=local\n' >"$T/inventory"
docker cp "$T/inventory" "$AN:/play/inventory"
docker exec "$AN" ansible-playbook -i /play/inventory /play/deploy/ansible/uptight-agent.yml \
	-e uptight_central_url=http://srv:8000 -e uptight_enrollment_token=$TOKEN -e uptight_apt_url=http://srv:8000/apt \
	-e uptight_archive_keyring=/tmp/keyring.gpg -e '{"uptight_agent_tags": {"role": "db"}}' >"$T/out" 2>&1 ||
	{ cat "$T/out" && fail "the Ansible play"; }
# shellcheck disable=SC2016 # dpkg-query formats
[ "$(in_c "$AN" dpkg-query -W -f='${Version}' uptight-agent)" = "$V1-0uptight1" ] || fail "Ansible: wrong package version"
in_c "$AN" systemctl is-enabled uptight-agent >/dev/null || fail "Ansible: uptight-agent not enabled"
in_c "$AN" grep -q '"role": "db"' /etc/uptight/agent.yaml || fail "Ansible: agent.yaml tags"
ok "Ansible play on Debian 12: keyring, source and uptight-agent from the signed test repository"

# PowerShell: PSScriptAnalyzer, and the filled installer parses.
PS=$ID-pwsh
PWSH_IMAGE=$PWSH_IMAGE_amd64
[ $A = amd64 ] || PWSH_IMAGE=$PWSH_IMAGE_arm64
CONTAINERS="$CONTAINERS $PS"
mkdir -p "$T/ps"
cp deploy/windows/install.ps1 "$T/install-agent.ps1" "$T/filled.ps1" "$T/ps/"
cat >"$T/ps/test.ps1" <<'EOF'
$ErrorActionPreference = 'Stop'
Set-PSRepository PSGallery -InstallationPolicy Trusted
Install-Module PSScriptAnalyzer -RequiredVersion $args[0] -Scope CurrentUser -Force
foreach ($f in '/w/install.ps1', '/w/install-agent.ps1', '/w/filled.ps1') {
  $errs = $null
  [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$errs) | Out-Null
  if ($errs) { $errs | Out-String | Write-Host; exit 1 }
  # Write-Host is how an installer talks to the person running it.
  $r = Invoke-ScriptAnalyzer -Path $f -Severity Warning, Error -ExcludeRule PSAvoidUsingWriteHost
  if ($r) { Write-Host $f; $r | Format-Table -AutoSize | Out-String -Width 200 | Write-Host; exit 1 }
}
$shared = [regex]::Match((Get-Content -Raw /w/install.ps1), '(?s)# BEGIN Install-UptightAgent.*# END Install-UptightAgent').Value
. ([scriptblock]::Create($shared))
if ((ConvertTo-UptightYamlString 'a"b\c' 'x') -ne '"a\"b\\c"') { Write-Host 'yaml quoting'; exit 1 }
$accepted = $true
try { ConvertTo-UptightYamlString "a`nb" 'x' | Out-Null } catch { $accepted = $false }
if ($accepted) { Write-Host 'a newline was accepted'; exit 1 }
Write-Host 'powershell ok'
EOF
docker create --name "$PS" "$PWSH_IMAGE" pwsh -NoProfile -File /w/test.ps1 "$PSSA_VERSION" >/dev/null
docker cp "$T/ps/." "$PS:/w"
docker start -a "$PS" >"$T/out" 2>&1 || { cat "$T/out" && fail "PowerShell checks"; }
grep -q 'powershell ok' "$T/out" || { cat "$T/out" && fail "PowerShell checks"; }
ok "PowerShell: parse, PSScriptAnalyzer $PSSA_VERSION, YAML quoting"

echo "all installer checks passed"
