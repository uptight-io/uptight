#!/bin/sh
# Fills the RELEASE DATA block of install-agent.sh or install-agent.ps1 with
# one release's agent SHA-256s, the release public keys and (for the shell
# installer) the apt archive keyring.
#
#   deploy/install/fill-release-data.sh -version X.Y.Z -sums SHA256SUMS \
#     -keys dist/keys/release-ed25519.pub -keyring dist/keys/uptight-archive-keyring.gpg \
#     IN OUT
#
# SHA256SUMS must already be verified (deploy/cloudflare-pages/deploy.sh
# checks its GPG signature first). Every one of the ten agent builds must be
# listed exactly once for X.Y.Z, or nothing is written.
set -eu

die() {
	printf 'fill-release-data: %s\n' "$*" >&2
	exit 1
}

VERSION="" SUMS="" KEYS="" KEYRING=""
while [ $# -gt 2 ]; do
	case "$1" in
	-version) VERSION=$2 ;;
	-sums) SUMS=$2 ;;
	-keys) KEYS=$2 ;;
	-keyring) KEYRING=$2 ;;
	*) die "unknown option $1" ;;
	esac
	shift 2
done
[ $# -eq 2 ] || die "usage: $0 -version X.Y.Z -sums FILE -keys FILE -keyring FILE IN OUT"
IN=$1 OUT=$2
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "-version must be x.y.z"
[ -r "$SUMS" ] || die "cannot read -sums $SUMS"
[ -r "$KEYS" ] || die "cannot read -keys $KEYS"
[ -s "$KEYRING" ] || die "-keyring $KEYRING is missing or empty"
if ! grep -q '^# BEGIN RELEASE DATA$' "$IN" || ! grep -q '^# END RELEASE DATA$' "$IN"; then
	die "$IN has no RELEASE DATA block"
fi

# The release keys: one line, 1 to 3 comma-separated base64 Ed25519 keys.
keys=$(grep -v '^#' "$KEYS" | tr -d ' \t\r\n')
printf '%s\n' "$keys" | grep -Eq '^[A-Za-z0-9+/]{43}=(,[A-Za-z0-9+/]{43}=){0,2}$' ||
	die "$KEYS does not hold 1 to 3 comma-separated base64 Ed25519 public keys"

# sha_for OS ARCH: the one SHA-256 SHA256SUMS lists for that agent build.
sha_for() {
	name="uptight-agent-$VERSION-$1-$2"
	[ "$1" = windows ] && name="$name.exe"
	found=$(awk -v n="$name" '
		{
			h = substr($0, 1, 64)
			if (length($0) <= 66 || h !~ /^[0-9a-f]+$/ || substr($0, 65, 1) != " ") next
			m = substr($0, 66, 1)
			if (m != " " && m != "*") next
			f = substr($0, 67)
			if (f == n || substr(f, length(f) - length(n)) == "/" n) print h
		}' "$SUMS" | sort -u)
	case "$found" in
	"") die "$SUMS lists no $name" ;;
	*"
"*) die "$SUMS lists $name with different hashes" ;;
	esac
	printf '%s' "$found"
}

# Every hash first: a failure inside a command substitution in an echo
# would not stop the script.
SHA_windows_amd64=$(sha_for windows amd64)
SHA_windows_arm64=$(sha_for windows arm64)
SHA_linux_amd64=$(sha_for linux amd64)
SHA_linux_arm64=$(sha_for linux arm64)
SHA_linux_arm=$(sha_for linux arm)
SHA_linux_386=$(sha_for linux 386)
SHA_darwin_amd64=$(sha_for darwin amd64)
SHA_darwin_arm64=$(sha_for darwin arm64)
SHA_freebsd_amd64=$(sha_for freebsd amd64)
SHA_freebsd_arm64=$(sha_for freebsd arm64)
keyring_b64=$(base64 <"$KEYRING" | tr -d '\n')

block=$(mktemp)
trap 'rm -f "$block"' EXIT
case "$IN" in
*.ps1)
	{
		echo '# BEGIN RELEASE DATA'
		echo "# Filled in by deploy/install/fill-release-data.sh for $VERSION."
		echo "\$ReleaseVersion = '$VERSION'"
		echo "\$ReleaseKeys = '$keys'"
		# shellcheck disable=SC2016 # PowerShell, not shell
		echo '$ReleaseSha256 = @{'
		echo "  'amd64' = '$SHA_windows_amd64'"
		echo "  'arm64' = '$SHA_windows_arm64'"
		echo '}'
		echo '# END RELEASE DATA'
	} >"$block"
	;;
*)
	{
		echo '# BEGIN RELEASE DATA'
		echo "# Filled in by deploy/install/fill-release-data.sh for $VERSION."
		echo "RELEASE_VERSION=\"$VERSION\""
		echo "RELEASE_KEYS=\"$keys\""
		echo "SHA256_linux_amd64=\"$SHA_linux_amd64\""
		echo "SHA256_linux_arm64=\"$SHA_linux_arm64\""
		echo "SHA256_linux_arm=\"$SHA_linux_arm\""
		echo "SHA256_linux_386=\"$SHA_linux_386\""
		echo "SHA256_darwin_amd64=\"$SHA_darwin_amd64\""
		echo "SHA256_darwin_arm64=\"$SHA_darwin_arm64\""
		echo "SHA256_freebsd_amd64=\"$SHA_freebsd_amd64\""
		echo "SHA256_freebsd_arm64=\"$SHA_freebsd_arm64\""
		echo "KEYRING_B64=\"$keyring_b64\""
		echo '# END RELEASE DATA'
	} >"$block"
	;;
esac

awk -v blockfile="$block" '
	/^# BEGIN RELEASE DATA$/ { while ((getline l < blockfile) > 0) print l; skip = 1; next }
	/^# END RELEASE DATA$/ { skip = 0; next }
	!skip { print }' "$IN" >"$OUT.tmp"
mv -f "$OUT.tmp" "$OUT"
