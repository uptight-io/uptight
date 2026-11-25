# The Uptight public demo: one image running PostgreSQL, central, uptight-web
# in read-only demo mode, an agent watching the machine itself and a feeder
# pushing made-up hosts. Build from the repository root:
#   docker build -f deploy/fly-demo/Dockerfile -t uptight-demo .
FROM golang:1.27 AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=demo
RUN CGO_ENABLED=0 go build -ldflags "-X main.Version=${VERSION}" -o /out/uptight ./cmd/uptight \
 && CGO_ENABLED=0 go build -ldflags "-X main.Version=${VERSION}" -o /out/uptight-agent ./cmd/uptight-agent

FROM node:22-alpine AS web
WORKDIR /app
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build && npm prune --omit=dev --omit=optional

FROM node:22-alpine
RUN apk add --no-cache postgresql17 su-exec tini curl ca-certificates \
 && adduser -D -u 10001 uptight
COPY --from=go /out/uptight /out/uptight-agent /usr/local/bin/
COPY --from=web /app/server.js /app/package.json /opt/uptight-web/
COPY --from=web /app/src /opt/uptight-web/src
COPY --from=web /app/views /opt/uptight-web/views
COPY --from=web /app/public /opt/uptight-web/public
COPY --from=web /app/node_modules /opt/uptight-web/node_modules
COPY deploy/fly-demo/config/ /opt/uptight-demo/config/
COPY deploy/fly-demo/entrypoint.sh deploy/fly-demo/feeder.sh /opt/uptight-demo/
EXPOSE 8080
ENTRYPOINT ["/sbin/tini", "--", "/opt/uptight-demo/entrypoint.sh"]
