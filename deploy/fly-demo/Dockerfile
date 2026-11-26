# The Uptight public demo: one image running PostgreSQL, central, uptight-web
# in read-only demo mode, an agent watching the machine itself and a feeder
# pushing made-up hosts. The runtime is Ubuntu 24.04, so the agent reports
# the machine's own packages (dpkg). Build from the repository root:
#   docker build -f deploy/fly-demo/Dockerfile -t uptight-demo .
# GO_TAGS=pro builds central as the paid edition, from a tree with the Pro
# overlay copied in (the Pro repository's deploy/fly-demo-pro does that).
FROM golang:1.27 AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=demo
ARG GO_TAGS=
RUN CGO_ENABLED=0 go build -tags "${GO_TAGS}" -ldflags "-X main.Version=${VERSION}" -o /out/uptight ./cmd/uptight \
 && CGO_ENABLED=0 go build -ldflags "-X main.Version=${VERSION}" -o /out/uptight-agent ./cmd/uptight-agent

# Debian (glibc) like the runtime, which takes its node binary from here.
FROM node:22-bookworm-slim AS web
WORKDIR /app
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build && npm prune --omit=dev --omit=optional

FROM ubuntu:24.04
ENV LANG=C.UTF-8 PATH=/usr/lib/postgresql/16/bin:$PATH
# PostgreSQL 16 from Ubuntu without its default cluster: entrypoint.sh
# makes a fresh one on every boot. setpriv (util-linux, in the base image)
# drops to the service users. PostgreSQL runs with JIT off (entrypoint.sh),
# so LLVM and the JIT bitcode (about 140 MB) are removed; nothing else uses
# them, and no apt runs in this image after the build.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-common \
 && sed -ri 's/^#?[[:space:]]*create_main_cluster[[:space:]]*=.*/create_main_cluster = false/' /etc/postgresql-common/createcluster.conf \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-16 tini curl ca-certificates \
 && rm -rf /usr/lib/postgresql/16/lib/bitcode /usr/lib/postgresql/16/lib/llvmjit*.so \
 && dpkg --purge --force-depends $(dpkg-query -W -f '${db:Status-Abbrev} ${binary:Package}\n' 'libllvm*' | awk '/^ii/ {print $2}') \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 10001 -m -s /usr/sbin/nologin uptight \
 && useradd -u 10002 -M -d /nonexistent -s /usr/sbin/nologin uptight-web
COPY --from=web /usr/local/bin/node /usr/local/bin/node
COPY --from=go /out/uptight /out/uptight-agent /usr/local/bin/
COPY --from=web /app/server.js /app/package.json /opt/uptight-web/
COPY --from=web /app/src /opt/uptight-web/src
COPY --from=web /app/views /opt/uptight-web/views
COPY --from=web /app/public /opt/uptight-web/public
COPY --from=web /app/node_modules /opt/uptight-web/node_modules
COPY deploy/fly-demo/config/ /opt/uptight-demo/config/
COPY deploy/fly-demo/entrypoint.sh deploy/fly-demo/feeder.sh /opt/uptight-demo/
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/uptight-demo/entrypoint.sh"]
