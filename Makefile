VERSION=0.14.0
NAME=uptight
PKG=$(NAME)-$(VERSION)
PKGVER=1
PKGPREFIX=$(VERSION)-0uptight$(PKGVER)
# Go binaries are built for the build host, so the packages are too.
ARCH := $(shell dpkg --print-architecture 2>/dev/null || echo amd64)
deb=$(NAME)_$(PKGPREFIX)~$(DISTROVER)_$(ARCH).deb
agentdeb=$(NAME)-agent_$(PKGPREFIX)~$(DISTROVER)_$(ARCH).deb
webdeb=$(NAME)-web_$(PKGPREFIX)~$(DISTROVER)_all.deb
SIGN=yes

ifeq ($(SIGN),yes)
	BUILDARGS=--sign-key=669F038855209102859FF3AD1DACDA16250FD68C
else
	BUILDARGS=-us -uc
endif

SOURCES := go.mod go.sum scripts/build.sh $(shell find cmd internal -name '*.go' -o -name '*.sql')

.PHONY: ubuntu web web-test ubuntu-web clean distclean build build-linux build-agents release-agents docker up down up-ha validate-examples test test-short lint nix-hashes check-containers check-containers-agent

# Packages: make clean; make uptight; make distclean;
# make ubuntu SIGN=no PKGVER=N DISTROVER=24.04
# Builds ./uptight and ./uptight-agent; fetches a pinned Go if the local one is too old.
$(NAME): $(SOURCES)
	scripts/build.sh $(VERSION)

# One source package, two binary packages: uptight (server) and uptight-agent.
$(deb): $(NAME) $(wildcard dist/ubuntu-$(DISTROVER)/debian/* dist/templates/*) deploy/agent.example.yaml
	@test -n "$(DISTROVER)" || { echo "set DISTROVER, e.g. make ubuntu DISTROVER=24.04"; exit 1; }
	rm -rf build/ubuntu-$(DISTROVER)
	mkdir -p build/ubuntu-$(DISTROVER)/$(PKG)
	cp -rp dist/ubuntu-$(DISTROVER)/debian build/ubuntu-$(DISTROVER)/$(PKG)
	dist/makeChangelog.sh "$(NAME)" "$(PKGPREFIX)~$(DISTROVER)" "$(VERSION)" > build/ubuntu-$(DISTROVER)/$(PKG)/debian/changelog
	cp -rp dist/templates/* build/ubuntu-$(DISTROVER)/$(PKG)
	cp -rp examples/config build/ubuntu-$(DISTROVER)/$(PKG)/examples
	cp deploy/agent.example.yaml build/ubuntu-$(DISTROVER)/$(PKG)
	cp $(NAME) $(NAME)-agent build/ubuntu-$(DISTROVER)/$(PKG)
	tar -C build/ubuntu-$(DISTROVER)/ -czf build/ubuntu-$(DISTROVER)/$(NAME)_$(VERSION).orig.tar.gz $(PKG)
	cd build/ubuntu-$(DISTROVER)/$(PKG); dpkg-buildpackage $(BUILDARGS)
	scripts/check-agent-deb.sh build/ubuntu-$(DISTROVER)/$(agentdeb)
	cp build/ubuntu-$(DISTROVER)/$(deb) build/ubuntu-$(DISTROVER)/$(agentdeb) .

ubuntu: $(NAME) $(deb)

# uptight-web is its own source package (Architecture: all, needs Node and npm >= 10
# to build). In Jenkins its stage is wrapped in catchError, so a web failure
# leaves the build UNSTABLE and the Go .debs are still published. Built for
# Ubuntu 22.04 and 24.04 only.
WEBDIR=build/web-ubuntu-$(DISTROVER)/$(NAME)-web-$(VERSION)

web:
	cd web && npm ci && npm run build

web-test:
	cd web && npm test

# The containers feature end to end on a real Docker Engine: central,
# PostgreSQL and the agent in containers, a compose stack, a crash loop, an
# unhealthy container and one-offs (needs the docker CLI with compose, or
# COMPOSE=..., curl, python3 and the images debian:12 and
# postgres:17-alpine; PULL=1 pulls them). About 5 minutes:
#   make check-containers [DOCKER_HOST=unix:///path/docker.sock]
# The agent's container watching alone (go test against the engine):
#   make check-containers-agent
check-containers:
	scripts/check-containers.sh

check-containers-agent:
	scripts/check-containers-agent.sh

ubuntu-web:
	@case "$(DISTROVER)" in 22.04|24.04) ;; *) echo "uptight-web is packaged for Ubuntu 22.04 and 24.04 only"; exit 1;; esac
	rm -rf build/web-ubuntu-$(DISTROVER)
	mkdir -p $(WEBDIR)
	cp -rp dist/web-ubuntu-$(DISTROVER)/debian $(WEBDIR)
	dist/makeChangelog.sh "$(NAME)-web" "$(PKGPREFIX)~$(DISTROVER)" "$(VERSION)" > $(WEBDIR)/debian/changelog
	cd web && cp -rp server.js package.json package-lock.json src views public ../$(WEBDIR)
	cp deploy/web.env.example $(WEBDIR)
	cd $(WEBDIR) && npm ci --omit=dev --omit=optional --ignore-scripts
	tar -C build/web-ubuntu-$(DISTROVER)/ -czf build/web-ubuntu-$(DISTROVER)/$(NAME)-web_$(VERSION).orig.tar.gz $(NAME)-web-$(VERSION)
	cd $(WEBDIR); dpkg-buildpackage $(BUILDARGS)
	scripts/check-web-deb.sh build/web-ubuntu-$(DISTROVER)/$(webdeb)
	cp build/web-ubuntu-$(DISTROVER)/$(webdeb) .

clean:
	rm -f $(NAME) $(NAME)-agent

distclean:
	rm -rf build
	rm -f *.deb

# Development targets.
build:
	go build -ldflags "-X main.Version=$(VERSION)" -o bin/uptight ./cmd/uptight
	go build -ldflags "-X main.Version=$(VERSION)" -o bin/uptight-agent ./cmd/uptight-agent

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-X main.Version=$(VERSION)" -o bin/uptight-linux-amd64 ./cmd/uptight
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "-X main.Version=$(VERSION)" -o bin/uptight-linux-arm64 ./cmd/uptight
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-X main.Version=$(VERSION)" -o bin/uptight-agent-linux-amd64 ./cmd/uptight-agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "-X main.Version=$(VERSION)" -o bin/uptight-agent-linux-arm64 ./cmd/uptight-agent

# AGENT_PLATFORMS are the os/arch pairs the agent is built for. Linux arm is
# ARMv7 (Raspberry Pi 2 and later, 32-bit OS).
AGENT_PLATFORMS = linux/amd64 linux/arm64 linux/arm linux/386 darwin/amd64 darwin/arm64 \
	windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

# Signed self-update (README "Agent upgrades"). RELEASE_PUBKEY is the base64
# public key from `uptight-release keygen`; agents built without it never
# update themselves. AGENT_UPGRADE_URL is where they download releases from
# (<url>/<version>/uptight-agent-<version>-<os>-<arch>[.exe] and .sig);
# agent.yaml upgrade_url overrides it. RELEASE_KEY is the private key file,
# used only by release-agents, on the offline signing host.
RELEASE_PUBKEY ?=
AGENT_UPGRADE_URL ?=
RELEASE_KEY ?=
SELFUPDATE_PKG = uptight.io/uptight/internal/agent/selfupdate
AGENT_LDFLAGS = -s -w -X main.Version=$(VERSION) -X $(SELFUPDATE_PKG).ReleaseKey=$(RELEASE_PUBKEY) -X $(SELFUPDATE_PKG).DefaultBaseURL=$(AGENT_UPGRADE_URL)

# Cross-builds the agent for every platform into bin/agents/, with a
# SHA256SUMS file (each build overwrites its own file).
build-agents:
	mkdir -p bin/agents
	@[ -n "$(RELEASE_PUBKEY)" ] || echo "note: RELEASE_PUBKEY is not set; these agents never update themselves"
	@for p in $(AGENT_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
		out=bin/agents/uptight-agent-$(VERSION)-$$os-$$arch$$ext; \
		echo "build $$out"; \
		GOOS=$$os GOARCH=$$arch GOARM=7 CGO_ENABLED=0 go build -trimpath -ldflags "$(AGENT_LDFLAGS)" -o $$out ./cmd/uptight-agent || exit 1; \
	done
	cd bin/agents && (command -v sha256sum >/dev/null && sha256sum $$(ls uptight-agent-$(VERSION)-* | grep -v '\.sig$$') || shasum -a 256 $$(ls uptight-agent-$(VERSION)-* | grep -v '\.sig$$')) > SHA256SUMS

# Builds every agent with the release key and download URL compiled in, then
# signs each binary (<binary>.sig) and checks the signatures. Publish
# bin/agents/uptight-agent-$(VERSION)-* (binaries and .sig files) under
# $(AGENT_UPGRADE_URL)/$(VERSION)/ before central moves to $(VERSION).
#   make release-agents RELEASE_KEY=/media/offline/release.key RELEASE_PUBKEY=<base64> AGENT_UPGRADE_URL=https://downloads.example.com/uptight-agent
release-agents:
	@[ -n "$(RELEASE_KEY)" ] && [ -n "$(RELEASE_PUBKEY)" ] && [ -n "$(AGENT_UPGRADE_URL)" ] || \
		{ echo "set RELEASE_KEY (private key file), RELEASE_PUBKEY (base64) and AGENT_UPGRADE_URL"; exit 1; }
	$(MAKE) build-agents
	go run ./cmd/uptight-release sign -key "$(RELEASE_KEY)" -pub "$(RELEASE_PUBKEY)" -version $(VERSION) $$(ls bin/agents/uptight-agent-$(VERSION)-* | grep -v '\.sig$$')
	go run ./cmd/uptight-release verify -pub "$(RELEASE_PUBKEY)" $$(ls bin/agents/uptight-agent-$(VERSION)-* | grep -v '\.sig$$')

docker:
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) -t uptight:$(VERSION) .

up:
	docker compose -f deploy/docker-compose.yaml up --build -d

# Two central nodes (uptight, uptight-b) behind an nginx lb on :8088, with
# uptight-web talking to central through the lb.
up-ha:
	UPTIGHT_WEB_API_URL=http://lb:8090 docker compose -f deploy/docker-compose.yaml --profile ha up --build -d

down:
	docker compose -f deploy/docker-compose.yaml --profile agent --profile ha down -v

validate-examples: build
	./bin/uptight validate --secrets-file deploy/secrets.example.yaml --strict-secrets examples/config

test:
	go test ./...

test-short:
	go test -short ./...

lint:
	go vet ./...

# Refresh vendorHash and npmDepsHash in flake.nix after go.sum or package-lock.json change.
nix-hashes:
	scripts/nix-hashes.sh
