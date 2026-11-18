FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -ldflags "-X main.Version=${VERSION}" -o /out/uptight ./cmd/uptight

FROM alpine:3.23
RUN apk add --no-cache git ca-certificates \
    && adduser -D -u 10001 uptight \
    && mkdir -p /var/lib/uptight && chown uptight /var/lib/uptight
COPY --from=build /out/uptight /usr/local/bin/uptight
USER uptight
EXPOSE 8090
ENTRYPOINT ["uptight", "server", "-c", "/etc/uptight/server.yaml"]
