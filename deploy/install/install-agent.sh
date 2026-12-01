#!/bin/sh
# Uptight agent installer for Linux, macOS and FreeBSD.
#
#   curl -fsSL https://uptight.io/install-agent.sh | sudo sh -s -- \
#     --central https://uptight.example.com --token-file /root/uptight-enroll.token
#   FreeBSD (as root): fetch -o - https://uptight.io/install-agent.sh | sh -s -- --central … --token-file …
#
# Ubuntu and Debian (amd64, arm64, armhf) get the uptight-agent package from
# apt.uptight.io; apt checks it against the repository key embedded below.
# Other Linux hosts (systemd), macOS (launchd) and FreeBSD (rc.d) get the
# agent binary, checked against the SHA-256 embedded below before anything
# is installed. Later upgrades come from apt, or from the agent's own signed
# self-update.
#
# The canonical copy is deploy/install/install-agent.sh in
# github.com/uptight-io/uptight. deploy/cloudflare-pages/deploy.sh fills
# the RELEASE DATA block from the release's GPG-signed SHA256SUMS and
# publishes the result as https://uptight.io/install-agent.sh. Run with
# --help for every option. Every step is in main, at the end, so a
# download cut short runs nothing.
set -eu

# BEGIN RELEASE DATA
# Filled in by deploy/install/fill-release-data.sh at site deploy. Empty in
# the repository: then only --version with a signature check works.
RELEASE_VERSION=""
RELEASE_KEYS=""
SHA256_linux_amd64=""
SHA256_linux_arm64=""
SHA256_linux_arm=""
SHA256_linux_386=""
SHA256_darwin_amd64=""
SHA256_darwin_arm64=""
SHA256_freebsd_amd64=""
SHA256_freebsd_arm64=""
KEYRING_B64=""
# END RELEASE DATA

DOWNLOADS_URL="https://downloads.uptight.io/uptight-agent"
APT_URL="https://apt.uptight.io"
APT_SUITE="stable"
DEB_REVISION="0uptight1"
KEYRING=/usr/share/keyrings/uptight-archive-keyring.gpg
APT_LIST=/etc/apt/sources.list.d/uptight.list
# The DER prefix of an Ed25519 SubjectPublicKeyInfo, before the 32 key bytes.
ED25519_DER_PREFIX='\060\052\060\005\006\003\053\145\160\003\041\000'

usage() {
	cat <<'EOF'
Installs the Uptight agent and enrolls it with central.

  install-agent.sh --central URL (--token-file FILE | --token TOKEN) [options]

  --central URL         central's base URL (https://, or http:// with --insecure-http)
  --token-file FILE     file holding the enrollment token (preferred)
  --token TOKEN         the enrollment token; it shows in ps and shell history,
                        so prefer --token-file or UPTIGHT_ENROLLMENT_TOKEN
  --tags k=v[,k=v]      static tags (may be repeated); "host" and "agent" are reserved
  --insecure-http       allow an http:// central (and --upgrade-url); labs only
  --ca-file PATH        extra CA certificate (PEM) the agent trusts for central
  --method M            auto (default), apt (Ubuntu/Debian) or binary
  --version X.Y.Z       install this version instead of the one this script embeds;
                        the binary method then checks its Ed25519 signature
                        (needs OpenSSL 3)
  --skip-signature      with --version and no OpenSSL 3: install without the
                        signature check (not recommended)
  --upgrade-url URL     download binaries from this mirror; also written to
                        agent.yaml as upgrade_url for signed self-update
  --apt-url URL         apt repository (default https://apt.uptight.io)
  --force               replace an existing agent.yaml (the old one is kept as .bak)
  --dry-run             print what would be done; change nothing
  --uninstall           remove the agent (agent.yaml and state are kept)
  -h, --help            this help

An existing agent.yaml is kept unless --force is given, so running this
again upgrades the agent and keeps its configuration.
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'install-agent: %s\n' "$*" >&2; }
die() {
	printf 'install-agent: %s\n' "$*" >&2
	exit 1
}

# run prints the command in a dry run and runs it otherwise.
run() {
	if [ "$DRY_RUN" = 1 ]; then
		say "+ $*"
	else
		"$@"
	fi
}

# put_file DEST MODE: writes stdin to DEST with MODE, atomically (root-owned:
# the installer runs as root).
put_file() {
	if [ "$DRY_RUN" = 1 ]; then
		say "+ write $1 (mode $2):"
		sed -e 's/^enrollment_token: .*/enrollment_token: <redacted>/' -e 's/^/    /'
		return 0
	fi
	_tmp="$1.uptight-new.$$"
	(umask 077 && cat >"$_tmp")
	chmod "$2" "$_tmp"
	mv -f "$_tmp" "$1"
}

have() { command -v "$1" >/dev/null 2>&1; }

sha256_of() {
	if have sha256sum; then
		sha256sum "$1" | cut -d' ' -f1
	elif have shasum; then
		shasum -a 256 "$1" | cut -d' ' -f1
	elif have sha256; then
		sha256 -q "$1"
	elif have openssl; then
		openssl dgst -sha256 -r "$1" | cut -d' ' -f1
	else
		die "no sha256sum, shasum, sha256 or openssl to check the download"
	fi
}

# download URL FILE
download() {
	case "$1" in
	https://*) _proto='=https' ;;
	*) _proto='=http,https' ;;
	esac
	if have curl; then
		curl -fsSL --retry 3 --proto "$_proto" -o "$2" "$1"
	elif have wget; then
		wget -q -O "$2" "$1"
	elif have fetch; then
		fetch -q -o "$2" "$1"
	else
		die "needs curl, wget or fetch to download $1"
	fi
}

# yq_str VALUE: VALUE as a double-quoted YAML string.
yq_str() {
	printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# no_ctl NAME VALUE: refuses control characters (a newline would inject YAML).
no_ctl() {
	case "$2" in
	*[[:cntrl:]]*) die "$1 must not contain control characters or newlines" ;;
	esac
}

parse_args() {
	CENTRAL="" TOKEN="${UPTIGHT_ENROLLMENT_TOKEN:-}" TOKEN_FILE="" TAGS="" INSECURE=0
	CA_FILE="" METHOD=auto VERSION="" SKIP_SIG=0 UPGRADE_URL="" FORCE=0 DRY_RUN=0 UNINSTALL=0
	while [ $# -gt 0 ]; do
		case "$1" in
		--central | --token | --token-file | --tags | --tag | --ca-file | --method | --version | --upgrade-url | --apt-url)
			[ $# -ge 2 ] || die "$1 needs a value"
			_v=$2
			case "$1" in
			--central) CENTRAL=$_v ;;
			--token) TOKEN=$_v ;;
			--token-file) TOKEN_FILE=$_v ;;
			--tags | --tag) TAGS="${TAGS:+$TAGS,}$_v" ;;
			--ca-file) CA_FILE=$_v ;;
			--method) METHOD=$_v ;;
			--version) VERSION=$_v ;;
			--upgrade-url) UPGRADE_URL=$_v ;;
			--apt-url) APT_URL=$_v ;;
			esac
			shift 2
			;;
		--central=* | --token=* | --token-file=* | --tags=* | --tag=* | --ca-file=* | --method=* | --version=* | --upgrade-url=* | --apt-url=*)
			_k=${1%%=*}
			_v=${1#*=}
			shift
			set -- "$_k" "$_v" "$@"
			;;
		--insecure-http) INSECURE=1 && shift ;;
		--skip-signature) SKIP_SIG=1 && shift ;;
		--force) FORCE=1 && shift ;;
		--dry-run) DRY_RUN=1 && shift ;;
		--uninstall) UNINSTALL=1 && shift ;;
		-h | --help) usage && exit 0 ;;
		*) die "unknown option $1 (see --help)" ;;
		esac
	done
	case "$METHOD" in auto | apt | binary) ;; *) die "--method must be auto, apt or binary" ;; esac
	if [ -n "$VERSION" ]; then
		printf '%s\n' "$VERSION" | grep -Eq '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$' ||
			die "--version must be x.y.z"
	else
		VERSION=$RELEASE_VERSION
	fi
	for _u in "$APT_URL" "${UPGRADE_URL:-https://x}"; do
		case "$_u" in
		https://?*) ;;
		http://?*) ;;
		*) die "$_u is not an http(s) URL" ;;
		esac
		no_ctl URL "$_u"
	done
	case "${UPGRADE_URL:-https://}" in
	http://*) [ "$INSECURE" = 1 ] || die "--upgrade-url http:// needs --insecure-http" ;;
	esac
}

detect_platform() {
	case "$(uname -s)" in
	Linux) OS=linux ;;
	Darwin) OS=darwin ;;
	FreeBSD) OS=freebsd ;;
	*) die "unsupported OS $(uname -s); see https://uptight.io/docs/ (Windows: install-agent.ps1)" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	armv7* | armv8l) ARCH=arm ;;
	i386 | i486 | i586 | i686) ARCH=386 ;;
	*) die "unsupported architecture $(uname -m)" ;;
	esac
	case "$OS/$ARCH" in
	linux/*) ;;
	darwin/amd64 | darwin/arm64 | freebsd/amd64 | freebsd/arm64) ;;
	*) die "no agent build for $OS/$ARCH" ;;
	esac
	DEB_ARCH=""
	if [ "$OS" = linux ] && have dpkg && have apt-get && [ -f /etc/debian_version ]; then
		DEB_ARCH=$(dpkg --print-architecture)
	fi
	if [ "$METHOD" = auto ]; then
		case "$DEB_ARCH" in
		amd64 | arm64 | armhf) METHOD=apt ;;
		*) METHOD=binary ;;
		esac
	fi
	if [ "$METHOD" = apt ]; then
		case "$DEB_ARCH" in
		amd64 | arm64 | armhf) ;;
		"") die "--method apt needs Ubuntu or Debian (dpkg and apt-get)" ;;
		*) die "apt.uptight.io has no $DEB_ARCH packages; use --method binary" ;;
		esac
	fi
	case "$OS" in
	linux)
		CONFIG_DIR=/etc/uptight
		BIN=/usr/local/bin/uptight-agent
		[ "$METHOD" = apt ] && BIN=/usr/bin/uptight-agent
		;;
	darwin)
		CONFIG_DIR="/Library/Application Support/Uptight"
		BIN=/usr/local/bin/uptight-agent
		;;
	freebsd)
		CONFIG_DIR=/usr/local/etc/uptight
		BIN=/usr/local/bin/uptight-agent
		;;
	esac
	CONFIG="$CONFIG_DIR/agent.yaml"
}

preflight() {
	if [ "$(id -u)" != 0 ]; then
		[ "$DRY_RUN" = 1 ] || die "run as root (curl ... | sudo sh -s -- ...)"
		warn "not root: a real run needs root"
	fi
	if [ "$OS" = linux ] && [ ! -d /run/systemd/system ]; then
		[ "$DRY_RUN" = 1 ] || die "this host is not running systemd; install the binary and a service by hand (https://uptight.io/docs/agent-linux.html)"
		warn "systemd is not running here: a real run would stop"
	fi
}

# read_config_inputs decides whether agent.yaml is written, and checks the
# values that go into it.
read_config_inputs() {
	WRITE_CONFIG=1
	if [ -e "$CONFIG" ] || [ -L "$CONFIG" ]; then
		if [ "$FORCE" = 1 ]; then
			say "Replacing $CONFIG (--force); the old one is kept as $CONFIG.bak"
		elif [ -n "$CENTRAL" ] || [ -n "$TOKEN" ] || [ -n "$TOKEN_FILE" ] || [ -n "$TAGS" ]; then
			say "Keeping the existing $CONFIG (--force replaces it); --central, --token and --tags are ignored"
			WRITE_CONFIG=0
		else
			WRITE_CONFIG=0
		fi
	fi
	[ "$WRITE_CONFIG" = 1 ] || return 0
	if [ -n "$TOKEN_FILE" ]; then
		[ -r "$TOKEN_FILE" ] || die "cannot read --token-file $TOKEN_FILE"
		TOKEN=$(tr -d ' \t\r\n' <"$TOKEN_FILE")
	fi
	[ -n "$CENTRAL" ] || die "--central URL is required (no $CONFIG yet)"
	[ -n "$TOKEN" ] || die "--token-file FILE (or UPTIGHT_ENROLLMENT_TOKEN) is required (no $CONFIG yet)"
	no_ctl --central "$CENTRAL"
	no_ctl "the enrollment token" "$TOKEN"
	[ "${#TOKEN}" -ge 16 ] || die "the enrollment token is shorter than 16 characters"
	case "$CENTRAL" in
	https://?*) ;;
	http://?*) [ "$INSECURE" = 1 ] || die "--central http:// needs --insecure-http (labs only)" ;;
	*) die "--central must be an https:// URL" ;;
	esac
	if [ -n "$CA_FILE" ]; then
		no_ctl --ca-file "$CA_FILE"
		case "$CA_FILE" in /*) ;; *) die "--ca-file must be an absolute path" ;; esac
		[ -r "$CA_FILE" ] || [ "$DRY_RUN" = 1 ] || die "cannot read --ca-file $CA_FILE"
	fi
	if [ -n "$TAGS" ]; then
		_old_ifs=$IFS
		IFS=,
		for _t in $TAGS; do
			case "$_t" in
			?*=*) ;;
			*) IFS=$_old_ifs && die "--tags wants key=value, not $_t" ;;
			esac
			_k=${_t%%=*}
			printf '%s\n' "$_k" | grep -Eq '^[A-Za-z0-9_.-]{1,63}$' || { IFS=$_old_ifs && die "tag key $_k: use letters, digits, _ . -"; }
			case "$(printf '%s' "$_k" | tr '[:upper:]' '[:lower:]')" in host | agent) IFS=$_old_ifs && die 'tags "host" and "agent" are reserved' ;; esac
			no_ctl "tag $_k" "${_t#*=}"
		done
		IFS=$_old_ifs
	fi
}

agent_yaml() {
	say "# Written by https://uptight.io/install-agent.sh. Options: https://uptight.io/docs/agent-config.html"
	say "central_url: $(yq_str "$CENTRAL")"
	say "enrollment_token: $(yq_str "$TOKEN")"
	[ "$INSECURE" = 1 ] && say "allow_insecure_http: true"
	[ -n "$CA_FILE" ] && say "ca_file: $(yq_str "$CA_FILE")"
	[ -n "$UPGRADE_URL" ] && say "upgrade_url: $(yq_str "$UPGRADE_URL")"
	if [ -n "$TAGS" ]; then
		say "tags:"
		_old_ifs=$IFS
		IFS=,
		for _t in $TAGS; do
			say "  $(yq_str "${_t%%=*}"): $(yq_str "${_t#*=}")"
		done
		IFS=$_old_ifs
	fi
	return 0
}

write_config() {
	[ "$WRITE_CONFIG" = 1 ] || return 0
	run mkdir -p "$CONFIG_DIR"
	if [ -e "$CONFIG" ] || [ -L "$CONFIG" ]; then
		run cp -p "$CONFIG" "$CONFIG.bak"
	fi
	agent_yaml | put_file "$CONFIG" 0600
}

# expected_sha256: the embedded SHA-256 for $OS/$ARCH, when installing the
# embedded version.
expected_sha256() {
	[ -n "$RELEASE_VERSION" ] && [ "$VERSION" = "$RELEASE_VERSION" ] || return 0
	case "$OS/$ARCH" in
	linux/amd64) printf '%s' "$SHA256_linux_amd64" ;;
	linux/arm64) printf '%s' "$SHA256_linux_arm64" ;;
	linux/arm) printf '%s' "$SHA256_linux_arm" ;;
	linux/386) printf '%s' "$SHA256_linux_386" ;;
	darwin/amd64) printf '%s' "$SHA256_darwin_amd64" ;;
	darwin/arm64) printf '%s' "$SHA256_darwin_arm64" ;;
	freebsd/amd64) printf '%s' "$SHA256_freebsd_amd64" ;;
	freebsd/arm64) printf '%s' "$SHA256_freebsd_arm64" ;;
	esac
}

have_openssl3() {
	have openssl || return 1
	openssl version 2>/dev/null | grep -Eq '^OpenSSL ([3-9]|[1-9][0-9])\.'
}

# check_sig BINARY SIGFILE: verifies the release signature with the
# embedded release keys, exactly as the agent's self-update does.
check_sig() {
	_bin=$1 _sig=$2 _d=$TMP/sig
	mkdir -p "$_d"
	if grep -q "$(printf '\r')" "$_sig" || [ "$(wc -l <"$_sig" | tr -d ' ')" != 6 ] || [ "$(tail -c 1 "$_sig" | od -An -c | tr -d ' ')" != '\n' ]; then
		die "the signature file is not six newline-terminated lines"
	fi
	_sigline() { sed -n "${1}p" "$_sig"; }
	[ "$(_sigline 1)" = uptight-agent-release-v1 ] || die "the signature file is not an agent release signature"
	[ "$(_sigline 2)" = "$VERSION" ] || die "the signature is for version $(_sigline 2), not $VERSION"
	[ "$(_sigline 3)/$(_sigline 4)" = "$OS/$ARCH" ] || die "the signature is for $(_sigline 3)/$(_sigline 4), not $OS/$ARCH"
	[ "$(_sigline 5)" = "$(sha256_of "$_bin")" ] || die "REFUSING: the download's SHA-256 does not match its signature"
	head -n 5 "$_sig" >"$_d/msg"
	_sigline 6 | tr -d '\n' | openssl base64 -d -A >"$_d/sig.bin" 2>/dev/null || true
	[ "$(wc -c <"$_d/sig.bin" | tr -d ' ')" = 64 ] || die "the signature is not 64 bytes of base64"
	_old_ifs=$IFS
	IFS=,
	for _k in $RELEASE_KEYS; do
		IFS=$_old_ifs
		# shellcheck disable=SC2059 # the prefix is octal escapes
		printf "$ED25519_DER_PREFIX" >"$_d/key.der"
		printf '%s' "$_k" | openssl base64 -d -A >>"$_d/key.der" 2>/dev/null || continue
		[ "$(wc -c <"$_d/key.der" | tr -d ' ')" = 44 ] || continue
		if openssl pkeyutl -verify -pubin -keyform DER -inkey "$_d/key.der" -rawin \
			-in "$_d/msg" -sigfile "$_d/sig.bin" >/dev/null 2>&1; then
			return 0
		fi
	done
	IFS=$_old_ifs
	die "REFUSING: the signature does not verify with the Uptight release keys"
}

# fetch_binary: downloads the agent to $TMP/uptight-agent and checks it.
fetch_binary() {
	[ -n "$VERSION" ] || die "this copy of the installer embeds no release; pass --version x.y.z"
	_base=${UPGRADE_URL:-$DOWNLOADS_URL}
	_url="$_base/$VERSION/uptight-agent-$VERSION-$OS-$ARCH"
	_want=$(expected_sha256)
	if [ -z "$_want" ]; then
		if [ -z "$RELEASE_KEYS" ]; then
			[ "$SKIP_SIG" = 1 ] || die "this copy of the installer embeds no release keys, so $VERSION cannot be checked (--skip-signature installs it unchecked)"
		elif ! have_openssl3; then
			[ "$SKIP_SIG" = 1 ] || die "$VERSION is not the version this installer embeds ($RELEASE_VERSION), and checking its signature needs OpenSSL 3 (--skip-signature installs it unchecked; the agent checks every later update itself)"
		else
			SKIP_SIG=0
		fi
	fi
	if [ "$DRY_RUN" = 1 ]; then
		say "+ download $_url"
		if [ -n "$_want" ]; then
			say "+ check its SHA-256 is $_want"
		elif [ "$SKIP_SIG" = 1 ]; then
			say "+ install it WITHOUT a signature check (--skip-signature)"
		else
			say "+ download $_url.sig and check it with the release keys"
		fi
		return 0
	fi
	say "Downloading $_url"
	download "$_url" "$TMP/uptight-agent" || die "download failed: $_url"
	if [ -n "$_want" ]; then
		_got=$(sha256_of "$TMP/uptight-agent")
		[ "$_got" = "$_want" ] || die "REFUSING: the download's SHA-256 is $_got, not $_want (the value this installer embeds for $VERSION $OS/$ARCH)"
		say "SHA-256 matches the release ($_want)"
	elif [ "$SKIP_SIG" = 1 ]; then
		warn "installing $VERSION WITHOUT a signature check (--skip-signature)"
	else
		download "$_url.sig" "$TMP/uptight-agent.sig" || die "download failed: $_url.sig"
		check_sig "$TMP/uptight-agent" "$TMP/uptight-agent.sig"
		say "Signature verified with the Uptight release key"
	fi
	chmod 0755 "$TMP/uptight-agent"
}

# install_binary_file: puts the checked binary at $BIN (a rename, so a
# running agent keeps its old inode until it restarts).
install_binary_file() {
	run mkdir -p "${BIN%/*}"
	if [ "$DRY_RUN" = 1 ]; then
		say "+ install -m 0755 uptight-agent $BIN"
		return 0
	fi
	cp "$TMP/uptight-agent" "$BIN.uptight-new.$$"
	chmod 0755 "$BIN.uptight-new.$$"
	mv -f "$BIN.uptight-new.$$" "$BIN"
	say "Installed $("$BIN" version 2>/dev/null || echo "$BIN")"
}

# The service files below are copies of deploy/uptight-agent.service,
# deploy/macos/com.uptight.agent.plist and deploy/freebsd/uptight_agent;
# scripts/check-installer.sh fails when they differ.
systemd_unit() {
	cat <<'UPTIGHT_UNIT'
[Unit]
Description=Uptight monitoring agent
After=network-online.target
Wants=network-online.target

[Service]
# Root reads /proc for every user and runs `pm2 jlist` as each pm2
# daemon's own user; it runs no other commands and opens no port.
User=root
ExecStart=/usr/local/bin/uptight-agent run -c /etc/uptight/agent.yaml -log-file /var/log/uptight-agent/uptight-agent.log
# Creates /var/log/uptight-agent. Rotate it with copytruncate.
LogsDirectory=uptight-agent
Restart=always
RestartSec=5
# Exit 78 (EX_CONFIG) means agent.yaml needs editing (the log names the key):
# fix it, then systemctl restart uptight-agent. Exit 75 is a signed
# self-update (or its rollback) asking to be started again: restarted.
RestartPreventExitStatus=78
# Creates /var/lib/uptight-agent (agent.key, assignment.json, buffer/).
StateDirectory=uptight-agent
StateDirectoryMode=0700
ProtectSystem=full
# Signed self-update replaces /usr/local/bin/uptight-agent (README "Agent
# upgrades"). With auto_upgrade: false in agent.yaml, delete this line to
# keep /usr read-only for the agent.
ReadWritePaths=-/usr/local/bin
# Must stay off: the agent switches to the pm2 daemon's user for pm2 jlist.
NoNewPrivileges=no
# Optional: UPTIGHT_ENROLLMENT_TOKEN, UPTIGHT_SECRET_* variables.
EnvironmentFile=-/etc/uptight/agent.env

[Install]
WantedBy=multi-user.target
UPTIGHT_UNIT
}

launchd_plist() {
	cat <<'UPTIGHT_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  Uptight agent as a launchd daemon (runs as root, starts at boot).
  Install:
    sudo install -m 0755 uptight-agent /usr/local/bin/uptight-agent
    sudo mkdir -p "/Library/Application Support/Uptight" /Library/Logs/Uptight
    sudo cp agent.example.yaml "/Library/Application Support/Uptight/agent.yaml"   # then edit it
    sudo cp com.uptight.agent.plist /Library/LaunchDaemons/
    sudo launchctl bootstrap system /Library/LaunchDaemons/com.uptight.agent.plist
  Restart after a config change: sudo launchctl kickstart -k system/com.uptight.agent
  Remove: sudo launchctl bootout system/com.uptight.agent
-->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.uptight.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/uptight-agent</string>
    <string>run</string>
    <string>-c</string>
    <string>/Library/Application Support/Uptight/agent.yaml</string>
    <string>-log-file</string>
    <string>/Library/Logs/Uptight/uptight-agent.log</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <!-- Restart after any non-zero exit: a crash, a config error (exit 78; fix agent.yaml and it
       recovers on the next start) and exit 75, a signed self-update (or its rollback) asking to be
       started again on the binary now at /usr/local/bin/uptight-agent. Not after a clean exit. -->
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
    <key>Crashed</key>
    <true/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>/Library/Logs/Uptight/uptight-agent.out.log</string>
  <key>StandardErrorPath</key>
  <string>/Library/Logs/Uptight/uptight-agent.out.log</string>
</dict>
</plist>
UPTIGHT_PLIST
}

freebsd_rcd() {
	cat <<'UPTIGHT_RCD'
#!/bin/sh
#
# PROVIDE: uptight_agent
# REQUIRE: LOGIN NETWORKING
# KEYWORD: shutdown
#
# Uptight agent rc.d script. Install:
#   install -m 0755 uptight-agent /usr/local/bin/uptight-agent
#   install -m 0555 uptight_agent /usr/local/etc/rc.d/uptight_agent
#   mkdir -p /usr/local/etc/uptight && cp agent.example.yaml /usr/local/etc/uptight/agent.yaml   # then edit it
#   sysrc uptight_agent_enable=YES && service uptight_agent start
#
# uptight_agent_enable (bool): YES to start at boot. Default NO.
# uptight_agent_config (str):  agent.yaml. Default /usr/local/etc/uptight/agent.yaml.
# uptight_agent_logfile (str): log file. Default /var/log/uptight-agent.log.

. /etc/rc.subr

name="uptight_agent"
rcvar="uptight_agent_enable"

load_rc_config $name

: ${uptight_agent_enable:="NO"}
: ${uptight_agent_config:="/usr/local/etc/uptight/agent.yaml"}
: ${uptight_agent_logfile:="/var/log/uptight-agent.log"}

pidfile="/var/run/${name}.pid"
procname="/usr/local/bin/uptight-agent"
command="/usr/sbin/daemon"
# daemon(8) keeps the pid file and restarts the agent 10 s after it exits
# (a config error too: fix agent.yaml, then service uptight_agent restart).
# A signed self-update relies on it: the agent exits 75 after replacing
# /usr/local/bin/uptight-agent, and daemon(8) starts the new binary.
command_args="-r -R 10 -P ${pidfile} -o ${uptight_agent_logfile}.out ${procname} run -c ${uptight_agent_config} -log-file ${uptight_agent_logfile}"

run_rc_command "$1"
UPTIGHT_RCD
}

deb_installed() {
	# shellcheck disable=SC2016 # a dpkg-query format, not a shell expansion
	have dpkg-query && [ "$(dpkg-query -W -f='${db:Status-Status}' uptight-agent 2>/dev/null || true)" = installed ]
}

install_apt() {
	[ -n "$VERSION" ] || die "this copy of the installer embeds no release; pass --version x.y.z"
	say "Installing uptight-agent $VERSION from $APT_URL ($DEB_ARCH)"
	run install -d -m 0755 /usr/share/keyrings
	if have dpkg-query && dpkg-query -S "$KEYRING" >/dev/null 2>&1; then
		say "Keeping $KEYRING (owned by the uptight-archive-keyring package)"
	elif [ -n "$KEYRING_B64" ]; then
		if [ "$DRY_RUN" = 1 ]; then
			say "+ write $KEYRING (the Uptight archive key embedded in this script)"
		else
			printf '%s' "$KEYRING_B64" | base64 -d >"$TMP/keyring.gpg" || die "the embedded keyring is not valid base64"
			[ -s "$TMP/keyring.gpg" ] || die "the embedded keyring is empty"
			install -m 0644 "$TMP/keyring.gpg" "$KEYRING"
		fi
	elif [ ! -s "$KEYRING" ]; then
		die "this copy of the installer embeds no archive key, and $KEYRING is missing"
	fi
	_line="deb [signed-by=$KEYRING] $APT_URL $APT_SUITE main"
	if [ -f "$APT_LIST" ] && grep -Eq "^deb .*$APT_URL $APT_SUITE main( |\$)" "$APT_LIST"; then
		say "Keeping $APT_LIST"
	else
		printf '%s\n' "$_line" | put_file "$APT_LIST" 0644
	fi
	# Only this source is refreshed; apt checks its InRelease signature.
	run apt-get update -o Dir::Etc::sourcelist="$APT_LIST" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 ||
		die "apt-get update failed for $APT_URL (see above); nothing else was changed"
	if [ "$DRY_RUN" = 0 ] && ! apt-cache show "uptight-agent=$VERSION-$DEB_REVISION" >/dev/null 2>&1; then
		die "$APT_URL has no uptight-agent $VERSION-$DEB_REVISION for $DEB_ARCH"
	fi
	# agent.yaml goes in place before the package: its postinst keeps an
	# existing file, so the agent starts enrolled.
	remove_binary_mode
	write_config
	run env DEBIAN_FRONTEND=noninteractive apt-get install -y "uptight-agent=$VERSION-$DEB_REVISION"
	run systemctl enable uptight-agent
	run systemctl restart uptight-agent
}

# remove_binary_mode: a unit in /etc/systemd/system (from a binary install)
# would override the packaged unit and keep running /usr/local/bin.
remove_binary_mode() {
	[ -f /etc/systemd/system/uptight-agent.service ] || return 0
	say "Removing the earlier binary install (/etc/systemd/system/uptight-agent.service, /usr/local/bin/uptight-agent)"
	run systemctl disable --now uptight-agent || true
	run rm -f /etc/systemd/system/uptight-agent.service /usr/local/bin/uptight-agent
	run systemctl daemon-reload
}

install_linux_binary() {
	deb_installed && die "the uptight-agent package is installed here; use --method apt (or apt-get remove uptight-agent first)"
	fetch_binary
	install_binary_file
	write_config
	systemd_unit | put_file /etc/systemd/system/uptight-agent.service 0644
	run systemctl daemon-reload
	run systemctl enable uptight-agent
	run systemctl restart uptight-agent
}

install_darwin() {
	fetch_binary
	install_binary_file
	write_config
	run mkdir -p /Library/Logs/Uptight
	launchd_plist | put_file /Library/LaunchDaemons/com.uptight.agent.plist 0644
	run launchctl bootout system/com.uptight.agent 2>/dev/null || true
	run launchctl bootstrap system /Library/LaunchDaemons/com.uptight.agent.plist
}

install_freebsd() {
	fetch_binary
	install_binary_file
	write_config
	run mkdir -p /usr/local/etc/rc.d
	freebsd_rcd | put_file /usr/local/etc/rc.d/uptight_agent 0555
	run sysrc uptight_agent_enable=YES
	run service uptight_agent restart
}

uninstall() {
	case "$OS" in
	linux)
		if deb_installed; then
			run apt-get remove -y uptight-agent
			say "Kept $APT_LIST and $KEYRING; delete them to drop the repository."
		else
			run systemctl disable --now uptight-agent || true
			run rm -f /etc/systemd/system/uptight-agent.service /usr/local/bin/uptight-agent
			run systemctl daemon-reload
		fi
		;;
	darwin)
		run launchctl bootout system/com.uptight.agent || true
		run rm -f /Library/LaunchDaemons/com.uptight.agent.plist "$BIN"
		;;
	freebsd)
		run service uptight_agent stop || true
		run sysrc -x uptight_agent_enable || true
		run rm -f /usr/local/etc/rc.d/uptight_agent "$BIN"
		;;
	esac
	say "Uninstalled. Kept $CONFIG and the agent's state (its key); delete them to remove the host for good."
}

main() {
	parse_args "$@"
	detect_platform
	[ "$DRY_RUN" = 1 ] && say "Dry run: nothing is changed."
	say "Platform: $OS/$ARCH, method: $METHOD${VERSION:+, version: $VERSION}"
	if [ "$UNINSTALL" = 1 ]; then
		preflight
		uninstall
		return 0
	fi
	preflight
	read_config_inputs
	TMP=$(mktemp -d 2>/dev/null || mktemp -d -t uptight)
	trap 'rm -rf "$TMP"' EXIT
	trap 'exit 130' INT TERM
	case "$OS/$METHOD" in
	linux/apt) install_apt ;;
	linux/binary) install_linux_binary ;;
	darwin/*) install_darwin ;;
	freebsd/*) install_freebsd ;;
	esac
	if [ "$DRY_RUN" = 1 ]; then
		say "Dry run done."
	else
		say "The agent enrolls with central on its first push. Its config: $CONFIG"
	fi
}

main "$@"
