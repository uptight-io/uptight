#!/bin/bash
# Asserts the contents and maintainer scripts of a uptight-agent .deb: the
# upgrade script and the upgrade and remediation units are shipped next to
# uptight-agent.service, and no maintainer script ever starts, stops or
# restarts the upgrade or remediation service (either may be running the
# install). Usage: check-agent-deb.sh <deb>
# Prints the first failure and exits 1; silent on success.
set -u

deb=${1:?usage: check-agent-deb.sh <deb>}
fail() { echo "check-agent-deb: $*" >&2; exit 1; }

listing=$(dpkg-deb -c "$deb") || fail "cannot list $deb"
paths=$(echo "$listing" | awk '{print $6}')

script=./usr/lib/uptight-agent/uptight-agent-upgrade
echo "$listing" | awk -v p="$script" '$6 == p && $1 == "-rwxr-xr-x" && $2 == "root/root" {ok=1} END {exit !ok}' ||
	fail "missing $script as -rwxr-xr-x root/root"

# debhelper installs units under /lib (11, 12) or /usr/lib (13, merged-usr);
# all three must be in the same directory.
unitdir=
for u in uptight-agent.service uptight-agent-upgrade.service uptight-agent-upgrade.path \
	uptight-agent-remediate.service uptight-agent-remediate.path; do
	p=$(echo "$paths" | grep -xE "\./(usr/)?lib/systemd/system/${u//./\\.}") || fail "missing ./lib/systemd/system/$u"
	[ "$(echo "$p" | wc -l)" -eq 1 ] || fail "$u is shipped more than once: $p"
	d=${p%/*}
	[ -z "$unitdir" ] || [ "$d" = "$unitdir" ] || fail "$u is in $d, not next to the others in $unitdir"
	unitdir=$d
done

ctrl=$(mktemp -d) || fail "mktemp"
trap 'rm -rf "$ctrl"' EXIT
dpkg-deb -e "$deb" "$ctrl" || fail "cannot extract the control files of $deb"
for s in postinst prerm postrm; do
	[ -f "$ctrl/$s" ] || fail "no $s"
	if grep -n 'uptight-agent-upgrade\.service' "$ctrl/$s" >&2; then
		fail "$s names uptight-agent-upgrade.service"
	fi
	if grep -n 'uptight-agent-remediate\.service' "$ctrl/$s" >&2; then
		fail "$s names uptight-agent-remediate.service"
	fi
done
grep -qE "deb-systemd-invoke start '?uptight-agent-remediate\.path'?" "$ctrl/postinst" ||
	fail "postinst does not start uptight-agent-remediate.path"
grep -qE "deb-systemd-invoke stop '?uptight-agent-remediate\.path'?" "$ctrl/prerm" ||
	fail "prerm does not stop uptight-agent-remediate.path"
grep -qE "deb-systemd-invoke start '?uptight-agent-upgrade\.path'?" "$ctrl/postinst" ||
	fail "postinst does not start uptight-agent-upgrade.path"
grep -qE "deb-systemd-invoke .*'?uptight-agent\.service'?" "$ctrl/postinst" ||
	fail "postinst does not (re)start uptight-agent.service"
grep -qE "deb-systemd-invoke stop '?uptight-agent-upgrade\.path'?" "$ctrl/prerm" ||
	fail "prerm does not stop uptight-agent-upgrade.path"
exit 0
