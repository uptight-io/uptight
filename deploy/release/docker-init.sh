#!/bin/sh
# docker-init.sh: the first-run setup of deploy/release/compose.yaml (the
# compose file published as https://uptight.io/compose.yaml). compose.yaml's
# init service runs it, as root, in the uptight image, with the "etc" volume
# at /etc/uptight, before db, uptight and uptight-web start.
#
# On the first run it writes, and on later runs it only checks:
#   db_password          Postgres's password, 0400 70:70 (the postgres user of
#                        the postgres alpine image, whose entrypoint reads
#                        POSTGRES_PASSWORD_FILE again after dropping root)
#   server.yaml          central's config, 0400 10001:10001: the package's
#                        server.yaml (gen_server_yaml, from uptight.postinst)
#                        with built-in sign-in, a new secret key, API, MCP,
#                        enrollment and relay tokens, then four exact-line
#                        edits for the container: listen on 0.0.0.0:8090, the
#                        db service's database_url, public_url from
#                        UPTIGHT_PUBLIC_URL and unprivileged ping
#   secrets.yaml         ${secret:name} values, comments only, 0600 10001
#   config/uptight.yaml  the starter config, 0640 10001
#   web.env              uptight-web's UPTIGHT_API_URL and relay token
#                        (UPTIGHT_WEB_TOKEN), 0400 1000:1000 (node)
# It never overwrites a file. A server.yaml without its db_password is an
# error: a new password would not match the database's.
#
# usage (from the directory holding compose.yaml):
#   docker compose run --rm init                        the first-run setup (up runs it)
#   docker compose run --rm init set-public-url URL     change the public_url it wrote
#   docker compose run --rm -T init set-license < license.key
#                                                       install a Pro license key
#   docker-init.sh selftest                             the image build's own check
set -eu

ETC=${UPTIGHT_ETC:-/etc/uptight}
SHARE=${UPTIGHT_SHARE:-/usr/share/uptight}
UPTIGHT_ID=10001:10001
WEB_ID=1000:1000
PG_ID=70:70
STATE=.docker-init

log() { echo "uptight: $*"; }
die() {
	echo "uptight: error: $*" >&2
	exit 1
}

# gen_server_yaml, fill_web_token, has_config_yaml and rand_key: the
# package's own blocks, cut from dist/ubuntu-18.04/debian/uptight.postinst
# when the image is built.
# shellcheck source=/dev/null
. "$SHARE/postinst-blocks.sh"

rand_hex() {
	h=$(od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n')
	[ "${#h}" -eq $(($1 * 2)) ] || die "could not read /dev/urandom"
	printf '%s' "$h"
}

# put FILE OWNER MODE writes stdin to FILE through a temporary file, so a
# failed run never leaves half a file behind. It never replaces a file.
put() {
	{ [ ! -e "$1" ] && [ ! -L "$1" ]; } || die "$1 exists; not overwriting it"
	cat >"$1.init-tmp"
	chown "$2" "$1.init-tmp"
	chmod "$3" "$1.init-tmp"
	mv "$1.init-tmp" "$1"
}

# check_url URL fails unless URL is http(s)://host[:port], with no path.
check_url() {
	case $1 in
	http://* | https://*) ;;
	*) die "public URL '$1' must start with http:// or https://" ;;
	esac
	rest=${1#*://}
	case $rest in
	'' | */* | *[!]A-Za-z0-9.:[-]*) die "public URL '$1' must be scheme://host[:port], with no path" ;;
	esac
}

# container_edits PASSWORD PUBLIC_URL edits gen_server_yaml's output on
# stdin for the container. Each line must match exactly once.
container_edits() {
	PW="$1" URL="$2" awk '
		$0 == "listen: 127.0.0.1:8090" { print "listen: 0.0.0.0:8090"; n["listen"]++; next }
		$0 == "database_url: \"\"   # postgres://uptight:<password>@localhost:5432/uptight?sslmode=disable" {
			print "database_url: postgres://uptight:" ENVIRON["PW"] "@db:5432/uptight?sslmode=disable"; n["db"]++; next
		}
		$0 == "public_url: http://localhost:8091" { print "public_url: " ENVIRON["URL"]; n["url"]++; next }
		$0 == "ping_privileged: true" { print "ping_privileged: false"; n["ping"]++; next }
		{ print }
		END { exit !(n["listen"] == 1 && n["db"] == 1 && n["url"] == 1 && n["ping"] == 1) }'
}

state_get() {
	[ -f "$ETC/$STATE" ] || return 0
	sed -n "s/^$1=//p" "$ETC/$STATE" | tail -n 1
}

setup() {
	[ "$(id -u)" = 0 ] || die "run me as root (compose.yaml's init service has user: \"0:0\")"
	[ -d "$ETC" ] || die "$ETC is not a directory (mount the etc volume there)"
	url=${UPTIGHT_PUBLIC_URL:-http://localhost:8091}
	url=${url%/}
	made=

	if [ ! -e "$ETC/server.yaml" ] && [ ! -L "$ETC/server.yaml" ]; then
		check_url "$url"
		# The postgres user must reach db_password through this directory.
		chmod 0755 "$ETC"
		if [ -e "$ETC/db_password" ]; then
			# An earlier run stopped after this; keep its password.
			pw=$(tr -d '\n' <"$ETC/db_password")
		else
			pw=$(rand_hex 16)
			printf '%s\n' "$pw" | put "$ETC/db_password" "$PG_ID" 0400
			made="$made db_password"
		fi
		case $pw in
		'' | *[!0-9a-f]*) die "$ETC/db_password is not 32 hex characters" ;;
		esac
		key=$(rand_key)
		gen=$(gen_server_yaml "$SHARE/server.example.yaml" "$(rand_hex 32)" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 32)" "$key") ||
			die "could not fill in $SHARE/server.example.yaml"
		tmp=$ETC/server.yaml.gen-tmp
		{
			echo "# Written by docker-init.sh (compose.yaml's init service) on first start."
			echo "# Edit it with: docker compose exec -u 0 uptight vi /etc/uptight/server.yaml"
			echo "# then: docker compose restart uptight. The database password is also in"
			echo "# /etc/uptight/db_password, which Postgres read once, when it was created."
			echo "# Back up the etc volume: auth.secret_key seals the two-factor seeds."
			echo
		} >"$tmp"
		printf '%s\n' "$gen" | container_edits "$pw" "$url" >>"$tmp" || {
			rm -f "$tmp"
			die "server.example.yaml no longer has the lines docker-init.sh edits"
		}
		put "$ETC/server.yaml" "$UPTIGHT_ID" 0400 <"$tmp"
		rm -f "$tmp"
		printf 'public_url=%s\n' "$url" | put "$ETC/$STATE" 0:0 0644
		made="$made server.yaml"
		if ! has_config_yaml "$ETC/config"; then
			mkdir -p "$ETC/config"
			chown "$UPTIGHT_ID" "$ETC/config"
			chmod 0750 "$ETC/config"
			put "$ETC/config/uptight.yaml" "$UPTIGHT_ID" 0640 <"$SHARE/starter.yaml"
			made="$made config/uptight.yaml"
		fi
	elif [ ! -e "$ETC/db_password" ]; then
		die "$ETC/server.yaml is there but db_password is not: put the password from server.yaml's database_url in it (mode 0400, owner 70:70)"
	fi

	if [ ! -e "$ETC/secrets.yaml" ] && [ ! -L "$ETC/secrets.yaml" ]; then
		put "$ETC/secrets.yaml" "$UPTIGHT_ID" 0600 <"$SHARE/secrets.example.yaml"
		made="$made secrets.yaml"
	fi

	if [ ! -e "$ETC/web.env" ] && [ ! -L "$ETC/web.env" ]; then
		# The relay token comes from server.yaml's auth.web_tokens, through
		# the package's own fill_web_token.
		{
			echo "# uptight-web's settings (README \"uptight-web\"), written by docker-init.sh."
			echo "# compose.yaml's web service reads it at start; restart web after a change."
			echo "UPTIGHT_API_URL=http://uptight:8090"
			echo "UPTIGHT_WEB_TOKEN="
		} >"$ETC/web.env.fill-tmp"
		fill_web_token "$ETC/web.env.fill-tmp" /nonexistent "$ETC/server.yaml" ||
			{
				rm -f "$ETC/web.env.fill-tmp"
				die "no relay token (auth.web_tokens) in $ETC/server.yaml for web.env"
			}
		put "$ETC/web.env" "$WEB_ID" 0400 <"$ETC/web.env.fill-tmp"
		rm -f "$ETC/web.env.fill-tmp"
		made="$made web.env"
	fi

	if [ -n "$made" ]; then
		log "wrote$made in $ETC"
	else
		log "$ETC is already set up; nothing changed"
	fi
	gen_url=$(state_get public_url)
	if [ -n "$gen_url" ] && [ "$gen_url" != "$url" ] && grep -qxF "public_url: $gen_url" "$ETC/server.yaml"; then
		log "UPTIGHT_PUBLIC_URL is $url, but server.yaml's public_url is $gen_url (from the first start). To use $url:"
		log "  docker compose run --rm init set-public-url $url && docker compose restart uptight"
	fi
	if [ -n "$made" ]; then
		log "next: open $(state_get public_url) and sign in as the first admin with the one-time"
		log "setup link (valid 1h) that central logs once it is up:"
		log "  docker compose logs uptight | grep setup_url"
		log "or make a new one: docker compose exec uptight uptight users setup-link --admin <your-name>"
	fi
}

# set_public_url URL rewrites the public_url line setup wrote, and nothing
# else: a public_url edited by hand is left alone.
set_public_url() {
	[ "$(id -u)" = 0 ] || die "run me as root"
	[ $# -eq 1 ] || die "usage: set-public-url URL"
	new=${1%/}
	check_url "$new"
	old=$(state_get public_url)
	[ -n "$old" ] || die "$ETC/server.yaml was not written by docker-init.sh; edit its public_url by hand"
	n=$(grep -c -x -F "public_url: $old" "$ETC/server.yaml" || true)
	[ "$n" = 1 ] || die "server.yaml's public_url is no longer the $old docker-init.sh wrote; edit it by hand"
	cp -p "$ETC/server.yaml" "$ETC/server.yaml.init-tmp"
	OLD="public_url: $old" NEW="public_url: $new" awk '
		$0 == ENVIRON["OLD"] { print ENVIRON["NEW"]; next }
		{ print }' "$ETC/server.yaml" >"$ETC/server.yaml.init-tmp"
	mv "$ETC/server.yaml.init-tmp" "$ETC/server.yaml"
	printf 'public_url=%s\n' "$new" >"$ETC/$STATE.init-tmp"
	chmod 0644 "$ETC/$STATE.init-tmp"
	mv "$ETC/$STATE.init-tmp" "$ETC/$STATE"
	log "public_url is now $new. Next: docker compose restart uptight"
	case $new in
	https://localhost* | http://localhost* | https://127.* | http://127.*) ;;
	https://*) log "other machines reach uptight-web only with UPTIGHT_WEB_BIND=0.0.0.0 in .env, then: docker compose up -d" ;;
	esac
}

# set_license installs the Pro license key read from stdin as
# /etc/uptight/license.key, where the Pro edition looks for it.
set_license() {
	[ "$(id -u)" = 0 ] || die "run me as root"
	[ -d "$ETC" ] || die "$ETC is not a directory"
	[ ! -t 0 ] || die "give the key on stdin: docker compose run --rm -T init set-license < license.key"
	k=$(tr -d ' \t\r\n')
	case $k in
	uptight-1.*.*) ;;
	*) die "that is not a license key (one line starting uptight-1.)" ;;
	esac
	case $k in
	*[!A-Za-z0-9._-]*) die "that is not a license key (one line starting uptight-1.)" ;;
	esac
	printf '%s\n' "$k" >"$ETC/license.key.init-tmp"
	chown "$UPTIGHT_ID" "$ETC/license.key.init-tmp"
	chmod 0400 "$ETC/license.key.init-tmp"
	mv "$ETC/license.key.init-tmp" "$ETC/license.key"
	log "wrote $ETC/license.key. With UPTIGHT_EDITION=-pro in .env: docker compose up -d"
	log "(central reads the key at start and daily; docker compose restart uptight applies a new key now)"
}

# selftest runs setup in a scratch directory and checks what it wrote, so
# that a change to server.example.yaml or the postinst blocks fails the
# image build rather than a user's first start.
selftest() {
	t=$(mktemp -d)
	trap 'rm -rf "$t"' EXIT
	mkdir "$t/etc"
	UPTIGHT_ETC="$t/etc" UPTIGHT_PUBLIC_URL=https://192.0.2.1:8091 "$0" >/dev/null
	e=$t/etc
	pw=$(cat "$e/db_password")
	grep -qx "listen: 0.0.0.0:8090" "$e/server.yaml" || die "selftest: listen"
	grep -qx "database_url: postgres://uptight:$pw@db:5432/uptight?sslmode=disable" "$e/server.yaml" || die "selftest: database_url"
	grep -qx "public_url: https://192.0.2.1:8091" "$e/server.yaml" || die "selftest: public_url"
	grep -qx "ping_privileged: false" "$e/server.yaml" || die "selftest: ping_privileged"
	grep -qx "  mode: native" "$e/server.yaml" || die "selftest: auth.mode"
	tok=$(sed -n 's/^UPTIGHT_WEB_TOKEN=//p' "$e/web.env")
	[ "${#tok}" -ge 32 ] || die "selftest: web.env token"
	grep -qx "      token: \"$tok\"" "$e/server.yaml" || die "selftest: relay token differs"
	grep -qx "UPTIGHT_API_URL=http://uptight:8090" "$e/web.env" || die "selftest: web.env API URL"
	[ "$(stat -c '%u:%g %a' "$e/db_password")" = "70:70 400" ] || die "selftest: db_password owner or mode"
	[ "$(stat -c '%u:%g %a' "$e/server.yaml")" = "10001:10001 400" ] || die "selftest: server.yaml owner or mode"
	[ "$(stat -c '%u:%g %a' "$e/web.env")" = "1000:1000 400" ] || die "selftest: web.env owner or mode"
	{ [ -f "$e/config/uptight.yaml" ] && [ -f "$e/secrets.yaml" ]; } || die "selftest: starter or secrets"
	sum=$(cat "$e/server.yaml" "$e/web.env" "$e/db_password" | md5sum)
	UPTIGHT_ETC="$e" "$0" >/dev/null
	[ "$(cat "$e/server.yaml" "$e/web.env" "$e/db_password" | md5sum)" = "$sum" ] || die "selftest: a second run changed a file"
	UPTIGHT_ETC="$e" "$0" set-public-url https://uptight.example.net >/dev/null
	grep -qx "public_url: https://uptight.example.net" "$e/server.yaml" || die "selftest: set-public-url"
	echo "uptight: docker-init.sh selftest passed"
}

case ${1:-setup} in
setup) setup ;;
set-public-url)
	shift
	set_public_url "$@"
	;;
set-license) set_license ;;
selftest) selftest ;;
-h | --help | help) sed -n '2,/^set -eu/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//' ;;
*) die "unknown command $1 (setup, set-public-url, set-license)" ;;
esac
