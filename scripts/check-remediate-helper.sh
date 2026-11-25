#!/bin/bash
# Tests `uptight-agent remediate-apply` (the root helper of
# uptight-agent-remediate.service) for real, in a throwaway Debian or Ubuntu
# container, against a local file:// apt repository of dummy packages with
# several versions: it upgrades, never downgrades, refuses packages that are
# not installed, honours apt-mark hold and the deny list, never removes a
# package, needs allow_kernel for kernel packages, refuses a malformed
# request and reports /run/reboot-required. It changes the container's
# packages: never run it on a real host. Usage (a linux binary in bin/):
#   GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/linux-arm64/uptight-agent ./cmd/uptight-agent
#   docker run --rm -v "$PWD:/src:ro" ubuntu:24.04 bash /src/scripts/check-remediate-helper.sh /src/bin/linux-arm64/uptight-agent
# Prints "ALL PASSED", or the first failure and exits 1.
set -eu
agent_bin=${1:?usage: check-remediate-helper.sh <linux uptight-agent binary>}
[ -f /.dockerenv ] || [ -n "${UPTIGHT_REMEDIATE_TEST_OK:-}" ] || {
	echo "check-remediate-helper: run this in a throwaway container only" >&2
	exit 1
}
export DEBIAN_FRONTEND=noninteractive
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends dpkg-dev jq >/dev/null

mkdir -p /build /repo
# mk NAME VERSION [CONTROL-LINE] [POSTINST-COMMAND]
mk() {
	local name=$1 ver=$2 extra=${3:-} post=${4:-} d
	d=/build/$name-$ver
	mkdir -p "$d/DEBIAN" "$d/usr/share/$name"
	echo "$name $ver" >"$d/usr/share/$name/VERSION"
	{
		echo "Package: $name"
		echo "Version: $ver"
		echo "Architecture: all"
		echo "Maintainer: Test <test@example.com>"
		[ -z "$extra" ] || echo "$extra"
		echo "Description: remediation test package $name"
	} >"$d/DEBIAN/control"
	if [ -n "$post" ]; then
		printf '#!/bin/sh\n%s\n' "$post" >"$d/DEBIAN/postinst"
		chmod 755 "$d/DEBIAN/postinst"
	fi
	dpkg-deb -Zgzip --build "$d" "/build/${name}_${ver}_all.deb" >/dev/null
}
mk uptfix 1.0-1
mk uptfix 1.1-1 "" "touch /run/reboot-required"
mk uptdown 1.0-1
mk uptdown 2.0-1
mk uptheld 1.0-1
mk uptheld 1.1-1
mk uptvictim 1.0-1
mk uptconf 1.0-1
mk uptconf 1.1-1 "Conflicts: uptvictim"
mk linux-image-uptk 1.0-1
mk uptdep 1.0-1
mk uptdep 1.1-1 "Depends: linux-image-uptk"
mk uptlater 1.0-1
mk uptlater 1.2-1
mk uptdenied 1.0-1
mk uptdenied 1.1-1
mk uptstale 1.0-1
mk uptstale 1.1-1

# The repository has every version except uptdown 2.0-1, which is
# installed by hand (newer than anything in the repository).
for f in /build/*.deb; do
	case $f in */uptdown_2.0-1_all.deb) ;; *) cp "$f" /repo/ ;; esac
done
(cd /repo && dpkg-scanpackages --multiversion . >Packages 2>/dev/null)
echo "deb [trusted=yes] file:/repo ./" >/etc/apt/sources.list.d/remtest.list
# A pin that makes apt's candidate for uptdown a DOWNGRADE.
printf 'Package: uptdown\nPin: version 1.0-1\nPin-Priority: 1001\n' >/etc/apt/preferences.d/uptdown
apt-get update -qq >/dev/null
dpkg -i /build/uptfix_1.0-1_all.deb /build/uptdown_2.0-1_all.deb /build/uptheld_1.0-1_all.deb \
	/build/uptvictim_1.0-1_all.deb /build/uptconf_1.0-1_all.deb /build/uptdep_1.0-1_all.deb \
	/build/uptlater_1.0-1_all.deb /build/uptdenied_1.0-1_all.deb /build/uptstale_1.0-1_all.deb >/dev/null
apt-mark hold uptheld >/dev/null
rm -f /run/reboot-required

# The agent binary and agent.yaml, as the deb installs them.
install -m 0755 "$agent_bin" /usr/bin/uptight-agent
install -d -m 0755 /etc/uptight
yaml() {
	printf 'central_url: https://uptight.example.com\nenrollment_token: t\n%s' "$1" >/etc/uptight/agent.yaml
	chmod 0600 /etc/uptight/agent.yaml
}
yaml 'remediation:
  enabled: true
  deny: ["uptdenied"]
'
dir=/var/lib/uptight-agent/remediate
install -d -m 0700 /var/lib/uptight-agent "$dir"

ver() { dpkg-query -W -f='${Version}' "$1"; }
# req ID JSON-PACKAGES: writes the request as the agent does, runs the helper
# as uptight-agent-remediate.service does, and prints the result file.
req() {
	printf '{"id":"%s","packages":%s}\n' "$1" "$2" >"$dir/request"
	chmod 0600 "$dir/request"
	uptight-agent remediate-apply -c /etc/uptight/agent.yaml 2>"/tmp/helper-$1.log" || true
	[ ! -e "$dir/request" ] || fail "request $1 not removed"
	[ ! -e "$dir/running" ] || fail "running file of $1 not removed"
	cat "$dir/results/$1.json"
}
field() { jq -r "$2" <<<"$1"; }

echo "--- apt itself would downgrade uptdown (the pin):"
apt-get -s install uptdown 2>/dev/null | grep '^Inst uptdown' || true

# 1. A target at or below the installed version: nothing installed (never a downgrade).
r=$(req 1 '[{"name":"uptdown","version":"1.0-1"}]')
[ "$(field "$r" .state)" = succeeded ] && [ "$(field "$r" '.packages[0].state')" = up_to_date ] || fail "1: $r"
[ "$(ver uptdown)" = 2.0-1 ] || fail "1: uptdown changed"
pass "target below installed: up_to_date, uptdown still 2.0-1"

# 2. The apt candidate is older than installed (pinned): refused, never downgraded.
r=$(req 2 '[{"name":"uptdown","version":"2.1-1"}]')
[ "$(field "$r" '.packages[0].state')" = not_available ] || fail "2: $r"
field "$r" '.packages[0].reason' | grep -q "never downgraded" || fail "2: reason $r"
[ "$(ver uptdown)" = 2.0-1 ] || fail "2: uptdown changed"
pass "candidate older than installed: not_available (never downgraded), uptdown still 2.0-1"

# 3. Not installed: the whole request is refused, nothing runs.
r=$(req 3 '[{"name":"uptfix","version":"1.1-1"},{"name":"uptnone","version":"1.0-1"}]')
[ "$(field "$r" .state)" = refused ] || fail "3: $r"
[ "$(field "$r" '.packages[] | select(.name=="uptnone") | .reason')" = "not installed" ] || fail "3: $r"
[ "$(ver uptfix)" = 1.0-1 ] || fail "3: uptfix changed"
pass "not installed: refused, uptfix untouched"

# 4. apt-mark hold is honoured.
r=$(req 4 '[{"name":"uptheld","version":"1.1-1"}]')
[ "$(field "$r" '.packages[0].state')" = held ] || fail "4: $r"
[ "$(ver uptheld)" = 1.0-1 ] || fail "4: uptheld changed"
pass "held: uptheld stays 1.0-1"

# 5. Never removes: uptconf 1.1-1 conflicts with the installed uptvictim.
r=$(req 5 '[{"name":"uptconf","version":"1.1-1"}]')
[ "$(field "$r" .state)" = refused ] || fail "5: $r"
field "$r" .reason | grep -q "would remove uptvictim" || fail "5: $r"
[ "$(ver uptvictim)" = 1.0-1 ] && [ "$(ver uptconf)" = 1.0-1 ] || fail "5: packages changed"
pass "an upgrade that would remove a package: refused, uptvictim still installed"

# 6. A kernel package pulled in as a dependency needs allow_kernel.
r=$(req 6 '[{"name":"uptdep","version":"1.1-1"}]')
[ "$(field "$r" .state)" = refused ] || fail "6: $r"
field "$r" .reason | grep -q "allow_kernel" || fail "6: $r"
dpkg-query -W linux-image-uptk >/dev/null 2>&1 && fail "6: kernel installed"
pass "a kernel dependency without allow_kernel: refused"

# 7. agent.yaml deny list.
r=$(req 7 '[{"name":"uptdenied","version":"1.1-1"}]')
[ "$(field "$r" .state)" = refused ] && field "$r" '.packages[0].reason' | grep -q "remediation.deny" || fail "7: $r"
[ "$(ver uptdenied)" = 1.0-1 ] || fail "7: changed"
pass "deny list: refused"

# 8. A malformed request (a shell injection attempt) is removed, never run.
printf '{"id":"8","packages":[{"name":"uptfix","version":"1.1-1; touch /tmp/pwned"}]}\n' >"$dir/request"
chmod 0600 "$dir/request"
if uptight-agent remediate-apply -c /etc/uptight/agent.yaml 2>/dev/null; then fail "8: exit 0"; fi
[ ! -e /tmp/pwned ] && [ ! -e "$dir/request" ] && [ ! -e "$dir/results/8.json" ] || fail "8"
[ "$(ver uptfix)" = 1.0-1 ] || fail "8: uptfix changed"
pass "malformed request: removed, nothing run"

[ ! -e /run/reboot-required ] || fail "reboot-required before any upgrade"

# 9. The upgrade itself, with reboot-required (uptfix's postinst creates it).
r=$(req 9 '[{"name":"uptfix","version":"1.1-1"}]')
[ "$(field "$r" .state)" = succeeded ] || fail "9: $r"
[ "$(field "$r" '.packages[0].state')" = upgraded ] && [ "$(field "$r" '.packages[0].from')" = 1.0-1 ] &&
	[ "$(field "$r" '.packages[0].to')" = 1.1-1 ] || fail "9: $r"
[ "$(field "$r" .reboot_required)" = true ] || fail "9: reboot_required $r"
[ "$(ver uptfix)" = 1.1-1 ] || fail "9: not upgraded"
pass "upgrade: uptfix 1.0-1 -> 1.1-1, reboot_required true"

# 10. The target is a floor: the candidate (newer than the target) is installed.
r=$(req 10 '[{"name":"uptlater","version":"1.1-1"}]')
[ "$(field "$r" '.packages[0].to')" = 1.2-1 ] && [ "$(ver uptlater)" = 1.2-1 ] || fail "10: $r"
pass "target 1.1-1, candidate 1.2-1 installed"

# 11. Remediation off in agent.yaml: refused, nothing runs.
yaml ''
r=$(req 11 '[{"name":"uptheld","version":"1.1-1"}]')
[ "$(field "$r" .state)" = refused ] && field "$r" .reason | grep -q "remediation.enabled" || fail "11: $r"
pass "remediation off: refused"

# 12. A world-writable agent.yaml is refused by the root checks.
yaml 'remediation:
  enabled: true
'
chmod 0666 /etc/uptight/agent.yaml
r=$(req 12 '[{"name":"uptconf","version":"1.0-1"}]')
[ "$(field "$r" .state)" = refused ] && field "$r" .reason | grep -q "root-owned" || fail "12: $r"
pass "world-writable agent.yaml: refused"

# 13. apt-get update fails (the repository's index is gone, like a mirror
# that is down): a candidate below the target is reported as stale lists,
# retryable, not as "not in this host's apt sources".
chmod 0600 /etc/uptight/agent.yaml
mv /repo/Packages /repo/Packages.away
r=$(req 13 '[{"name":"uptstale","version":"1.2-1"}]')
mv /repo/Packages.away /repo/Packages
[ "$(field "$r" .state)" = failed ] && [ "$(field "$r" '.packages[0].state')" = not_available ] || fail "13: $r"
field "$r" '.packages[0].reason' | grep -q "may be stale" || fail "13: reason $r"
[ "$(field "$r" .retryable)" = true ] || fail "13: retryable $r"
[ "$(ver uptstale)" = 1.0-1 ] || fail "13: uptstale changed"
pass "apt-get update failed: not_available with stale lists, retryable"

# 14. The same with a working update: the host's sources lack the version.
r=$(req 14 '[{"name":"uptstale","version":"1.2-1"}]')
field "$r" '.packages[0].reason' | grep -q "not in this host's apt sources" || fail "14: $r"
field "$r" '.packages[0].reason' | grep -q "stale" && fail "14: stale $r"
[ "$(field "$r" .retryable)" != true ] || fail "14: retryable $r"
pass "apt-get update fine: not_available, not retryable"

# Never removed anything: every package installed at the start is still there.
for p in uptfix uptdown uptheld uptvictim uptconf uptdep uptlater uptdenied uptstale; do
	dpkg-query -W -f='${db:Status-Abbrev}' "$p" | grep -q '^.i' || fail "$p no longer installed"
done
pass "no package was removed"
echo "--- result 9:"
cat "$dir/results/9.json" | jq .
echo ALL PASSED
