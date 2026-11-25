# The Uptight website (site/) as a static Fly.io app. Build from the
# repository root: docker build -f deploy/fly-site/Dockerfile .
FROM caddy:2.10-alpine
COPY deploy/fly-site/Caddyfile /etc/caddy/Caddyfile
COPY site/ /srv/
