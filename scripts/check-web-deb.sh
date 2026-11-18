#!/bin/bash
# Asserts the metadata and contents of a uptight-web .deb. Usage: check-web-deb.sh <deb>
# Prints the first failure and exits 1; silent on success.
set -u

deb=${1:?usage: check-web-deb.sh <deb>}
fail() { echo "check-web-deb: $*" >&2; exit 1; }

arch=$(dpkg-deb -f "$deb" Architecture) || fail "cannot read $deb"
[ "$arch" = all ] || fail "Architecture is '$arch', want 'all'"
dpkg-deb -f "$deb" Depends | grep -qF 'nodejs (>= 18.19)' || fail "Depends lacks 'nodejs (>= 18.19)'"

listing=$(dpkg-deb -c "$deb") || fail "cannot list $deb"
paths=$(echo "$listing" | awk '{print $6}')

for f in \
	./usr/share/uptight-web/server.js \
	./usr/share/uptight-web/public/dist/main.js \
	./usr/share/uptight-web/public/dist/status.css \
	./usr/share/uptight-web/public/dist/uptight.css \
	./usr/share/uptight-web/node_modules/express/package.json \
	./usr/share/uptight-web/node_modules/ejs/package.json; do
	echo "$paths" | grep -qxF "$f" || fail "missing $f"
done

# debhelper installs units under /lib on 22.04 and /usr/lib (merged-usr) on 24.04.
echo "$paths" | grep -qxE './(usr/)?lib/systemd/system/uptight-web\.service' || fail "missing ./lib/systemd/system/uptight-web.service"

if echo "$paths" | grep -q '\.node$'; then
	fail "native addon present: $(echo "$paths" | grep '\.node$' | head -1)"
fi
