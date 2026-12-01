{
  description = "Uptight monitoring: central server, agent and web UI";

  inputs = {
    # nixos-unstable: go.mod needs Go 1.27 (go_1_27 / buildGo127Module), which no
    # stable channel has yet (stable go is 1.26.8). haproxy-debugger uses unstable too.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    systems.url = "github:nix-systems/default";
    devenv.url = "github:cachix/devenv";
  };

  nixConfig = {
    extra-trusted-public-keys = "devenv.cachix.org-1:w1cLUi8dv3hnoSPGAuibQv+f9TZLr6cv/Hm9XgU50cw=";
    extra-substituters = "https://devenv.cachix.org";
  };

  outputs = { self, nixpkgs, devenv, systems, ... } @ inputs:
    let
      forEachSystem = nixpkgs.lib.genAttrs (import systems);
      lib = nixpkgs.lib;
      pname = "uptight";
      # the Makefile's VERSION= line, so the debs and Nix never drift
      # (cyclopsd hard-codes its version; Uptight's release source of truth is the Makefile)
      version = lib.removePrefix "VERSION=" (lib.findFirst (lib.hasPrefix "VERSION=")
        (throw "Makefile has no VERSION= line")
        (lib.splitString "\n" (builtins.readFile ./Makefile)));
      # no vendor directory, so the module hash is pinned (shared by uptight and uptight-agent)
      # refresh with: make nix-hashes
      vendorHash = "sha256-yIyGoP9kVXBdsCZRSgBRCskUJg0IdsIOHQNFv6mMPUA=";
      # web/package-lock.json's dependencies; refresh with: make nix-hashes
      npmDepsHash = "sha256-Ze6tMu+FhjXeNuS2v+eHiAJE2Q9EcwrT8ndZ6mmrPIg=";
    in
    {
      # package config for each system
      packages = forEachSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      rec {

        devenv-up = self.devShells.${system}.default.config.procfileScript;
        default = uptight;
        uptight = pkgs.buildGo127Module {
          inherit pname version vendorHash;
          subPackages = [ "cmd/uptight" ];

          # only the Go inputs (not cyclopsd's ./.): a docs or web commit must not rebuild and restart agents
          # (dist/, deploy/ and examples/ are read by postInstall and the cmd/uptight tests)
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [ ./go.mod ./go.sum ./cmd ./internal ./dist ./deploy ./examples ];
          };

          # static, like scripts/build.sh
          env.CGO_ENABLED = "0";
          # second guard (after -short) against Docker-backed tests in the sandbox
          env.UPTIGHT_SKIP_DB = "1";

          # linker flags (a list in current nixpkgs; -s -w as in scripts/build.sh)
          ldflags = [ "-s" "-w" "-X main.Version=${version}" ];

          # tests run in checks.<system>.go-tests, not on every deploy host
          doCheck = false;
          checkFlags = [ "-short" ];

          # the deb's /usr/share/uptight (dist/ubuntu-*/debian/uptight.install)
          postInstall = ''
            install -Dm0644 -t $out/share/uptight \
              dist/templates/server.example.yaml \
              dist/templates/secrets.example.yaml \
              dist/templates/env.example \
              dist/templates/starter.yaml
            mkdir -p $out/share/uptight/examples
            cp -r examples/config $out/share/uptight/examples/config
          '';

          meta = {
            license = lib.licenses.agpl3Plus;
            description = "Uptight monitoring and alerting server";
            mainProgram = "uptight";
          };
        };
        uptight-agent = pkgs.buildGo127Module {
          pname = "uptight-agent";
          inherit version vendorHash;
          subPackages = [ "cmd/uptight-agent" ];

          # only the agent's Go inputs: a hub, docs or web commit must not rebuild and restart agents
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [ ./go.mod ./go.sum ./cmd/uptight-agent ./internal ];
          };

          env.CGO_ENABLED = "0";
          env.UPTIGHT_SKIP_DB = "1";

          ldflags = [ "-s" "-w" "-X main.Version=${version}" ];

          # tests run in checks.<system>.go-tests, not on every deploy host
          doCheck = false;
          checkFlags = [ "-short" ];

          meta = {
            license = lib.licenses.agpl3Plus;
            description = "Uptight monitoring agent";
            mainProgram = "uptight-agent";
          };
        };
        uptight-web = pkgs.buildNpmPackage {
          pname = "uptight-web";
          inherit version npmDepsHash;
          src = ./web;
          nodejs = pkgs.nodejs_22;

          # as the deb build: esbuild runs from its @esbuild/<platform> package without its
          # postinstall
          npmRebuildFlags = [ "--ignore-scripts" ];
          # npm test listens on 127.0.0.1, which the darwin sandbox otherwise refuses
          __darwinAllowLocalNetworking = true;
          nativeBuildInputs = [ pkgs.makeWrapper ];

          # buildPhase is the default: npm run build (writes public/dist)

          doCheck = true;
          checkPhase = ''
            runHook preCheck
            npm test
            runHook postCheck
          '';

          # the deb's /usr/share/uptight-web (Makefile ubuntu-web): production dependencies only
          installPhase = ''
            runHook preInstall
            npm prune --omit=dev --omit=optional --no-save
            # prune leaves the emptied scope directories of dev-only platform packages (@esbuild)
            find node_modules -mindepth 1 -maxdepth 1 -name '@*' -type d -empty -delete
            mkdir -p $out/share/uptight-web
            cp -r server.js package.json src views public node_modules $out/share/uptight-web/
            makeWrapper ${pkgs.nodejs_22}/bin/node $out/bin/uptight-web \
              --add-flags $out/share/uptight-web/server.js \
              --set-default NODE_ENV production
            runHook postInstall
          '';

          # the deb has no Python dependency; neither does the runtime closure (see installPhase)
          disallowedReferences = [ pkgs.python3 ];

          # the invariants of scripts/check-web-deb.sh, plus the config-error exit code
          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck
            fail() { echo "uptight-web install check: $*" >&2; exit 1; }
            d=$out/share/uptight-web
            for f in server.js public/dist/main.js public/dist/status.css public/dist/uptight.css \
              node_modules/express/package.json node_modules/ejs/package.json; do
              [ -f "$d/$f" ] || fail "missing $f"
            done
            native=$(find $out -name '*.node' | head -n 1)
            [ -z "$native" ] || fail "native addon present: $native"
            for dev in esbuild @esbuild; do
              [ ! -e $d/node_modules/$dev ] || fail "dev dependency $dev not pruned"
            done
            set +e
            env -i $out/bin/uptight-web 2>stderr.txt
            code=$?
            set -e
            [ "$code" = 78 ] || fail "uptight-web with no config exited $code, want 78"
            grep -q 'UPTIGHT_API_URL is required' stderr.txt \
              || fail "uptight-web with no config did not say UPTIGHT_API_URL is required: $(cat stderr.txt)"
            runHook postInstallCheck
          '';

          meta = {
            license = lib.licenses.agpl3Plus;
            description = "Uptight web UI";
            mainProgram = "uptight-web";
          };
        };
      });

      # shell environment for development
      # nix develop --no-pure-eval
      devShells = forEachSystem
        (system:
          let
            pkgs = nixpkgs.legacyPackages.${system};
          in
          {
            default = devenv.lib.mkShell {
              inherit inputs pkgs;
              modules = [
                {
                  packages = with pkgs; [
                    go_1_27
                    gopls
                    nodejs_22
                    postgresql
                    jq
                    gnumake
                  ];

                  # static builds, like the Makefile's build-linux and scripts/build.sh
                  env.CGO_ENABLED = "0";
                  # never download a Go toolchain behind the shell's back (as scripts/build.sh)
                  env.GOTOOLCHAIN = "local";

                  enterShell = ''
                    go version
                    node --version
                  '';
                }
              ];
            };
          });

      # NixOS modules, in haproxy-debugger's style; one file each under nix/modules
      # (three sizeable modules would not keep this file readable)
      nixosModules = {
        uptight = import ./nix/modules/uptight.nix { inherit self; };
        uptight-agent = import ./nix/modules/uptight-agent.nix { inherit self; };
        uptight-web = import ./nix/modules/uptight-web.nix { inherit self; };
        # all three; every service is off until enabled
        default = { imports = [ self.nixosModules.uptight self.nixosModules.uptight-agent self.nixosModules.uptight-web ]; };
      };

      # not in cyclopsd: package builds, cmd/ Go tests, a version check and module tests
      # nix flake check --no-pure-eval
      checks = forEachSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        packageJson = lib.importJSON ./web/package.json;
        packageLock = lib.importJSON ./web/package-lock.json;
        webVersions = [
          { file = "web/package.json"; v = packageJson.version; }
          { file = "web/package-lock.json"; v = packageLock.version; }
          { file = "web/package-lock.json"; v = packageLock.packages."".version; }
        ];
        mismatches = lib.unique (map (w: "version mismatch: Makefile ${version}, ${w.file} ${w.v}")
          (lib.filter (w: w.v != version) webVersions));
      in
      {
        inherit (self.packages.${system}) uptight uptight-agent uptight-web;

        # pure evaluation of the NixOS modules (no Linux builder needed)
        module-eval = import ./nix/tests/eval.nix { inherit self nixpkgs pkgs; };

        # only the cmd/ packages' tests (buildGoModule tests its subPackages); internal/
        # has Docker-, network- and git-backed tests: make test covers it
        go-tests = self.packages.${system}.uptight.overrideAttrs {
          doCheck = true;
          subPackages = [ "cmd/uptight" "cmd/uptight-agent" ];
        };

        version-sync = pkgs.runCommand "uptight-version-sync" { } (
          if mismatches == [ ] then "touch $out"
          else ''
            ${lib.concatMapStrings (m: "echo ${lib.escapeShellArg m} >&2\n") mismatches}
            exit 1
          ''
        );
      }
      # NixOS VM test (hub, web and agents); needs a Linux builder with KVM:
      # nix build -L .#checks.x86_64-linux.nixos
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        nixos = import ./nix/tests/nixos.nix { inherit self pkgs version; };
      });
    };
}
