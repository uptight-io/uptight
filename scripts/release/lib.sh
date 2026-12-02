# shellcheck shell=sh
# Shared by the scripts in scripts/release (sourced, not run). POSIX sh.
# The caller sets PROG (its name) before sourcing.

# The Debian and Ubuntu images the packages and the apt index are built in,
# pinned by digest (multi-arch indexes): the same tag gives the same tools
# on CI and on the owner's Mac (colima), whatever the host's architecture.
# shellcheck disable=SC2034 # used by the scripts that source this
UBUNTU_1804_IMAGE=ubuntu:18.04@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98
# shellcheck disable=SC2034
UBUNTU_2404_IMAGE=ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

RELEASE_REPO=$(cd "$(dirname "$0")/../.." && pwd)

die() { echo "$PROG: $*" >&2; exit 1; }
note() { echo "$PROG: $*" >&2; }

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# abspath prints the absolute form of a path that may not exist yet.
abspath() {
	case $1 in
		/*) printf '%s\n' "$1" ;;
		*) printf '%s/%s\n' "$(pwd)" "$1" ;;
	esac
}

# relgo prints a go1.27.1 (see build-binaries.sh --go).
relgo() {
	"$RELEASE_REPO/scripts/release/build-binaries.sh" --go
}

# reltool runs scripts/release/reltool.go with the pinned Go.
reltool() {
	_go=$(relgo) || exit 1
	(cd "$RELEASE_REPO" && GOTOOLCHAIN=local GOENV=off GOFLAGS='' "$_go" run ./scripts/release/reltool.go "$@")
}

# in_docker IMAGE SETUP SCRIPT ARGS... runs SCRIPT ARGS in IMAGE as root,
# after the shell command SETUP (installing packages), with the repository
# and every directory named by an absolute argument (or after a '=' in
# one) mounted at the same path, the working directory too, and the
# release environment passed through. Files it creates are then given to
# the caller's uid and gid. The script sees RELEASE_IN_DOCKER=1.
in_docker() {
	_image=$1
	_setup=$2
	shift 2
	command -v docker >/dev/null 2>&1 || die "--docker needs docker (DOCKER_HOST for colima)"
	_mounts="$RELEASE_REPO
$(pwd)"
	for _a in "$@"; do
		_p=${_a##*=}
		case $_p in
			/*) ;;
			*) continue ;;
		esac
		while [ ! -d "$_p" ] && [ "$_p" != / ]; do _p=$(dirname "$_p"); done
		# One mount per directory: DIR/ and DIR are the same mount point.
		while [ "$_p" != / ] && [ "${_p%/}" != "$_p" ]; do _p=${_p%/}; done
		[ "$_p" = / ] || _mounts="$_mounts
$_p"
	done
	# A git worktree's .git is a file pointing into the main repository.
	if [ -f "$RELEASE_REPO/.git" ]; then
		_gd=$(sed -n 's/^gitdir: //p' "$RELEASE_REPO/.git")
		[ -z "$_gd" ] || _mounts="$_mounts
${_gd%/worktrees/*}"
	fi
	# Split the -v list on newlines only: paths may hold spaces.
	_ifs=$IFS
	IFS='
'
	# shellcheck disable=SC2046
	set -- --rm -i -w "$(pwd)" -e RELEASE_IN_DOCKER=1 -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
		-e SOURCE_DATE_EPOCH -e ARCHIVE_KEYRING -e DEBIAN_FRONTEND=noninteractive \
		$(printf '%s\n' "$_mounts" | sort -u | while IFS= read -r _m; do printf -- '-v\n%s:%s\n' "$_m" "$_m"; done) \
		"$_image" sh -c "($_setup) >/tmp/setup.log 2>&1 || { cat /tmp/setup.log >&2; exit 1; }; exec \"\$0\" \"\$@\"" "$@"
	IFS=$_ifs
	docker run "$@"
}

# give_back chowns paths to the caller outside docker (HOST_UID), so that
# CI's runner user can remove what a root container wrote.
give_back() {
	if [ "${RELEASE_IN_DOCKER:-0}" = 1 ] && [ -n "${HOST_UID:-}" ]; then
		chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" "$@"
	fi
}
