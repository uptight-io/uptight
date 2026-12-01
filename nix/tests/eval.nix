# checks.<system>.module-eval: pure evaluation tests of the NixOS modules.
# Nothing is built: each case evaluates an x86_64-linux NixOS system with
# lib.nixosSystem and compares units, files and assertions with lib.runTests,
# so it runs on darwin without a Linux builder.
{ self, nixpkgs, pkgs }:
let
  lib = nixpkgs.lib;
  uptightLib = import ../modules/lib.nix { inherit lib; };

  evalSystem = modules: lib.nixosSystem {
    system = "x86_64-linux";
    modules = [ self.nixosModules.default { system.stateVersion = "26.05"; } ] ++ modules;
  };
  evalWith = modules: (evalSystem modules).config;
  # the evaluated system's packages (never the check's pkgs, which may be darwin)
  sysPkgs = (evalSystem [ ]).pkgs;

  # without nixosModules.default: modules imported one at a time
  evalAlone = modules: (lib.nixosSystem {
    system = "x86_64-linux";
    modules = [ { system.stateVersion = "26.05"; } ] ++ modules;
  }).config;

  # only the uptight modules' failed assertions (assertion first: some NixOS messages
  # only evaluate when their assertion fails)
  failedAssertions = config: map (a: a.message)
    (lib.filter (a: !a.assertion && lib.hasPrefix "services.uptight" a.message) config.assertions);

  # only the uptight modules' warnings
  uptightWarnings = prefix: config: lib.filter (lib.hasPrefix prefix) config.warnings;

  agent = settings: evalWith [ { services.uptight-agent = { enable = true; } // settings; } ];
  agentUnit = config: config.systemd.services.uptight-agent;

  # the hub base: every testHub* case adds to it (separate modules, so nested
  # options merge). hub sets public_url, which native mode (the default)
  # needs: these cases run without uptight-web, which would provide it.
  hubBase = { enable = true; apiTokenFile = "/run/secrets/api"; };
  hubPublicUrl = { services.uptight.settings.public_url = "https://uptight.example"; };
  hub = extra: evalWith [ { services.uptight = hubBase; } hubPublicUrl { services.uptight = extra; } ];
  hubFinal = extra: (hub extra).services.uptight.finalSettings;
  hubUnit = config: config.systemd.services.uptight;
  fixtureConfigDir = ./fixtures/uptight-config;

  # the web base: every testWeb* case adds to it; a case may name its own
  # webTokenFile (or null) over the base's
  webBase = { enable = true; webTokenFile = lib.mkDefault "/run/secrets/web"; };
  web = extra: evalWith [ { services.uptight-web = webBase; } { services.uptight-web = extra; } ];
  webUnit = config: config.systemd.services.uptight-web;

  credList = [
    { env = "A"; id = "a"; file = "/s/a"; }
    { env = "B"; id = "b"; file = null; }
    { env = "C"; id = "c"; file = "/s/c"; ifUnset = true; }
  ];
  # the loopback table web/src/config.js and central's loopbackHost are tested
  # against; plainHttpOffHost must agree with every case
  loopbackFixture = builtins.fromJSON (builtins.readFile ../../web/test/fixtures/loopback.json);

  script = uptightLib.startScriptText { exec = "/bin/x run"; credentials = credList; };
  scriptLines = lib.filter (l: l != "") (lib.splitString "\n" script);

  tests = {
    testStartScriptText = {
      expr = {
        exportsA = lib.hasInfix ''export A="$(< "$CREDENTIALS_DIRECTORY/a")"'' script;
        noB = !(lib.hasInfix "B=" script);
        # a generated secret yields to the same variable from environmentFile
        exportsCIfUnset = lib.elem
          ''if [ -z "''${C:-}" ]; then export C="$(< "$CREDENTIALS_DIRECTORY/c")"; fi''
          scriptLines;
        lastLine = lib.last scriptLines;
        loadCredentials = uptightLib.loadCredentials credList;
        keygen = lib.filter (l: l != "") (lib.splitString "\n"
          (uptightLib.keygenScriptText [ { path = "/s/k"; command = "gen"; } ]));
        urlHosts = map uptightLib.urlHost
          [ "https://uptight.example.com" "http://localhost:8091" "http://[::1]:8091/x" "http://u@10.0.0.5:8091" ];
        plainHttp = map uptightLib.plainHttpOffHost [
          "https://10.0.0.5" "http://localhost:8091" "http://127.0.0.2" "http://[::1]:1"
          "http://uptight.localhost" "http://192.168.1.10:8091" "HTTP://10.0.0.5"
        ];
        ports = [ (uptightLib.listenPort "127.0.0.1:8091") (uptightLib.listenPort "[::]:8092") ];
        loopback = map uptightLib.isLoopback
          [ "127.0.0.1:8091" "localhost:1" "[::1]:2" "0.0.0.0:8091" "[::]:8092" "10.0.0.5:8091" ];
      };
      expected = {
        exportsA = true;
        noB = true;
        exportsCIfUnset = true;
        lastLine = "exec /bin/x run";
        loadCredentials = [ "a:/s/a" "c:/s/c" ];
        keygen = [ "if [ ! -s /s/k ]; then" "  gen > /s/k.tmp" "  mv /s/k.tmp /s/k" "fi" ];
        urlHosts = [ "uptight.example.com" "localhost" "::1" "10.0.0.5" ];
        plainHttp = [ false false false false false true true ];
        ports = [ 8091 8092 ];
        loopback = [ true true true false false false ];
      };
    };

    # every host of web/test/fixtures/loopback.json, as http://<host>:8091/:
    # the cases where Nix disagrees with central and uptight-web (none; a
    # stricter Nix would only refuse at eval what the runtime accepts)
    testPlainHttpLoopbackFixture = {
      expr = {
        disagree = map (c: c.host) (lib.filter
          (c: uptightLib.plainHttpOffHost "http://${c.host}:8091/" == c.loopback)
          loopbackFixture.cases);
        # the table really has both kinds of case
        cases = builtins.length loopbackFixture.cases > 30;
        both = lib.any (c: c.loopback) loopbackFixture.cases && lib.any (c: !c.loopback) loopbackFixture.cases;
      };
      expected = { disagree = [ ]; cases = true; both = true; };
    };

    # net.ParseIP's IPv6 spellings the table does not list
    testParseIPv6 = {
      expr = map uptightLib.parseIPv6 [
        "::1" "0000:0000:0000:0000:0000:0000:0000:0001" "1::" "::" "1:2:3:4:5:6:7:8"
        "1:2:3:4:5:6:7::" "1:2:3:4:5:6:7:8::" "::1:2:3:4:5:6:7:8" ":::1" "1:::2" "::1::"
        "12345::1" "::g" "::1%eth0" "::127.0.0.1:1" "1.2.3.4::" "::ffff:127.0.0.01" ""
      ];
      expected = [
        [ 0 0 0 0 0 0 0 1 ] [ 0 0 0 0 0 0 0 1 ] [ 1 0 0 0 0 0 0 0 ] [ 0 0 0 0 0 0 0 0 ] [ 1 2 3 4 5 6 7 8 ]
        [ 1 2 3 4 5 6 7 0 ] null null null null null
        null null null null null null null
      ];
    };

    testAgentFinalSettings = {
      expr = (agent {
        centralUrl = "https://c.example";
        settings = {
          tags.role = "web";
          probes.allow_hosts = [ "*.internal" ];
          aws_metadata = false;
        };
      }).services.uptight-agent.finalSettings;
      expected = {
        central_url = "https://c.example";
        tags = { role = "web"; };
        probes = { allow_hosts = [ "*.internal" ]; };
        aws_metadata = false;
      };
    };

    testAgentDefaults = {
      expr = (agent { }).services.uptight-agent.finalSettings;
      expected = { central_url = "https://uptight.example.com"; };
    };

    testAgentConfigFile =
      let
        config = agent { };
        cfg = config.services.uptight-agent;
        etc = config.environment.etc."uptight/agent.yaml";
      in
      {
        expr = {
          mode = etc.mode;
          source = etc.source == cfg.configFile;
          restartTrigger = lib.elem cfg.configFile (agentUnit config).restartTriggers;
        };
        expected = { mode = "0600"; source = true; restartTrigger = true; };
      };

    testAgentTokenCredential =
      let
        config = agent { enrollmentTokenFile = "/run/secrets/enroll"; };
        unit = agentUnit config;
      in
      {
        expr = {
          loadCredential = unit.serviceConfig.LoadCredential;
          tokenInSettings = lib.hasInfix "enroll" (builtins.toJSON config.services.uptight-agent.finalSettings);
          script = lib.hasInfix "uptight-agent-start" (toString unit.serviceConfig.ExecStart);
        };
        expected = {
          loadCredential = [ "enrollment-token:/run/secrets/enroll" ];
          tokenInSettings = false;
          script = true;
        };
      };

    testAgentSecretsViaCredential =
      let config = agent { secretsFile = "/run/secrets/agent.yaml"; };
      in {
        expr = {
          loaded = lib.elem "secrets:/run/secrets/agent.yaml" (agentUnit config).serviceConfig.LoadCredential;
          secretsFile = config.services.uptight-agent.finalSettings.secrets_file;
        };
        expected = {
          loaded = true;
          secretsFile = "/run/credentials/uptight-agent.service/secrets";
        };
      };

    testAgentUnitMatchesDeb =
      let
        config = agent { };
        unit = agentUnit config;
      in
      {
        expr = {
          serviceConfig = lib.getAttrs [
            "User" "Restart" "RestartSec" "RestartPreventExitStatus" "StateDirectory"
            "StateDirectoryMode" "ProtectSystem" "NoNewPrivileges" "SyslogIdentifier"
          ] unit.serviceConfig;
          wantedBy = unit.wantedBy;
          afterNetwork = lib.elem "network-online.target" unit.after;
          systemPath = lib.elem "/run/current-system/sw" unit.path;
          installed = builtins.elem config.services.uptight-agent.package config.environment.systemPackages;
          environmentFile = (agentUnit (agent { environmentFile = "/run/secrets/x.env"; })).serviceConfig.EnvironmentFile;
        };
        expected = {
          serviceConfig = {
            User = "root";
            Restart = "always";
            RestartSec = 5;
            RestartPreventExitStatus = 78;
            StateDirectory = "uptight-agent";
            StateDirectoryMode = "0700";
            ProtectSystem = "full";
            NoNewPrivileges = false;
            SyslogIdentifier = "uptight-agent";
          };
          wantedBy = [ "multi-user.target" ];
          afterNetwork = true;
          systemPath = true;
          installed = true;
          environmentFile = [ "/run/secrets/x.env" ];
        };
      };

    testAgentReservedSettings = {
      expr = map (m: builtins.head (lib.splitString " " m)) (failedAssertions (agent {
        settings = { enrollment_token = "x"; central_url = "https://a"; secrets_file = "/s"; };
      }));
      expected = [
        "services.uptight-agent.settings.enrollment_token"
        "services.uptight-agent.settings.central_url"
        "services.uptight-agent.settings.secrets_file"
      ];
    };

    testAgentHttpNeedsInsecure =
      let
        insecure = failedAssertions (agent { centralUrl = "http://c:8090"; });
        allowed = failedAssertions (agent { centralUrl = "http://c:8090"; settings.allow_insecure_http = true; });
      in
      {
        expr = {
          count = builtins.length insecure;
          names = lib.all (lib.hasInfix "allow_insecure_http") insecure;
          inherit allowed;
        };
        expected = { count = 1; names = true; allowed = [ ]; };
      };

    testAgentReservedTags =
      let failed = failedAssertions (agent { settings.tags.Host = "x"; });
      in {
        expr = { count = builtins.length failed; reserved = lib.all (lib.hasInfix "reserved") failed; };
        expected = { count = 1; reserved = true; };
      };

    testAgentRelativeTokenPath =
      let failed = failedAssertions (agent { enrollmentTokenFile = "token"; });
      in {
        expr = { count = builtins.length failed; absolute = lib.all (lib.hasInfix "must be an absolute path") failed; };
        expected = { count = 1; absolute = true; };
      };

    testAgentAloneEvaluates = {
      expr = (evalAlone [ self.nixosModules.uptight-agent { services.uptight-agent.enable = true; } ])
        .systemd.services.uptight-agent.after;
      expected = [ "network-online.target" ];
    };

    testHubDefaults =
      let
        final = hubFinal { };
        withPoll = hubFinal { settings.config.poll = "30s"; };
      in
      {
        expr = {
          listen = final.listen;
          pingPrivileged = final.ping_privileged;
          starter = lib.hasSuffix "uptight-starter-config" final.config.dir;
          apiToken = final ? api_token;
          poll = withPoll.config.poll;
          dirNextToPoll = withPoll.config ? dir;
        };
        expected = {
          listen = "127.0.0.1:8090";
          pingPrivileged = true;
          starter = true;
          apiToken = false;
          poll = "30s";
          dirNextToPoll = true;
        };
      };

    testHubCreateLocally =
      let
        config = hub { database.createLocally = true; };
        pg = config.services.postgresql;
        unit = hubUnit config;
      in
      {
        expr = {
          databaseUrl = config.services.uptight.finalSettings.database_url;
          userWins = (hubFinal { database.createLocally = true; settings.database_url = "postgres://x/y"; }).database_url;
          postgresql = pg.enable;
          ensureDatabases = pg.ensureDatabases;
          ensureUsers = map (u: u.name) pg.ensureUsers;
          ensureDBOwnership = (lib.head pg.ensureUsers).ensureDBOwnership;
          wants = lib.elem "postgresql.target" unit.wants;
          after = lib.elem "postgresql.target" unit.after;
          requires = lib.elem "postgresql.target" unit.requires;
        };
        expected = {
          databaseUrl = "postgres:///uptight?host=/run/postgresql&user=uptight";
          userWins = "postgres://x/y";
          postgresql = true;
          ensureDatabases = [ "uptight" ];
          ensureUsers = [ "uptight" ];
          ensureDBOwnership = true;
          wants = true;
          after = true;
          requires = false;
        };
      };

    testHubValidatedConfigDir = {
      expr = {
        validated = lib.hasSuffix "uptight-config-validated"
          (hubFinal { configDir = fixtureConfigDir; }).config.dir;
        plain = (hubFinal { configDir = fixtureConfigDir; validateConfig = false; }).config.dir;
      };
      expected = {
        validated = true;
        plain = "${fixtureConfigDir}";
      };
    };

    testHubCredentials =
      let
        config = hub {
          enrollmentTokenFile = "/run/secrets/enroll";
          mcpTokenFile = "/run/secrets/mcp";
          webTokenFile = "/run/secrets/web";
          databaseUrlFile = "/run/secrets/db";
          deadmanUrlFile = "/run/secrets/deadman";
          secretsFile = "/run/secrets/hub.yaml";
        };
      in
      {
        expr = {
          loadCredential = lib.sort lib.lessThan (hubUnit config).serviceConfig.LoadCredential;
          secretsFile = config.services.uptight.finalSettings.secrets_file;
        };
        expected = {
          loadCredential = [
            "api-token:/run/secrets/api"
            # native mode's generated key (authSecretKeyFile's default)
            "auth-secret-key:/var/lib/uptight/auth-secret-key"
            "database-url:/run/secrets/db"
            "deadman-url:/run/secrets/deadman"
            "enrollment-token:/run/secrets/enroll"
            "mcp-token:/run/secrets/mcp"
            "secrets:/run/secrets/hub.yaml"
            "web-token:/run/secrets/web"
          ];
          secretsFile = "/run/credentials/uptight.service/secrets";
        };
      };

    testHubUnitMatchesDeb =
      let
        config = hub { };
        unit = hubUnit config;
      in
      {
        expr = {
          serviceConfig = lib.getAttrs [
            "User" "Group" "StateDirectory" "Restart" "RestartSec" "RestartPreventExitStatus"
            "AmbientCapabilities" "SyslogIdentifier"
          ] unit.serviceConfig;
          systemUser = config.users.users.uptight.isSystemUser;
          home = config.users.users.uptight.home;
          git = builtins.elem sysPkgs.git unit.path;
          wantedBy = unit.wantedBy;
          installed = builtins.elem config.services.uptight.package config.environment.systemPackages;
          script = lib.hasInfix "uptight-start" (toString unit.serviceConfig.ExecStart);
          environmentFile = (hubUnit (hub { environmentFile = "/run/secrets/x.env"; })).serviceConfig.EnvironmentFile;
        };
        expected = {
          serviceConfig = {
            User = "uptight";
            Group = "uptight";
            StateDirectory = "uptight";
            Restart = "always";
            RestartSec = 5;
            RestartPreventExitStatus = 78;
            AmbientCapabilities = [ "CAP_NET_RAW" ];
            SyslogIdentifier = "uptight";
          };
          systemUser = true;
          home = "/var/lib/uptight";
          git = true;
          wantedBy = [ "multi-user.target" ];
          installed = true;
          script = true;
          environmentFile = [ "/run/secrets/x.env" ];
        };
      };

    testHubGitConfig = {
      expr = (hubFinal { settings.config.git = { url = "git@github.com:example/uptight-config.git"; }; }).config;
      expected = { git = { url = "git@github.com:example/uptight-config.git"; }; };
    };

    testHubConfigDirString = {
      expr = (hubFinal { configDir = "/etc/uptight/config"; }).config.dir;
      expected = "/etc/uptight/config";
    };

    testHubAssertions =
      let
        count = config: builtins.length (failedAssertions config);
        # hubBase has no database; these cases test one other assertion each
        hubDb = extra: hub ({ databaseUrlFile = "/run/secrets/db"; } // extra);
        noDatabase = failedAssertions (hub { });
      in
      {
        expr = {
          apiToken = count (hubDb { settings.api_token = "x"; });
          # header mode: native mode generates the API token
          noToken = count (evalWith [
            { services.uptight = { enable = true; databaseUrlFile = "/run/secrets/db"; settings.auth.mode = "header"; }; }
          ]);
          createLocallyAndUrlFile = count (hub { database.createLocally = true; databaseUrlFile = "/run/secrets/db"; });
          configDirAndGit = count (hubDb { configDir = fixtureConfigDir; settings.config.git.url = "x"; });
          settingsConfigDir = count (hubDb { settings.config.dir = "/etc/uptight/config"; });
          relative = count (hubDb { mcpTokenFile = "mcp"; });
          noDatabase = builtins.length noDatabase;
          noDatabaseMessage = lib.all (lib.hasPrefix "services.uptight needs a database") noDatabase;
          databaseSources = map count [
            (hub { database.createLocally = true; })
            (hub { databaseUrlFile = "/run/secrets/db"; })
            (hub { settings.database_url = "postgres:///uptight?host=/run/postgresql"; })
            (hub { environmentFile = "/run/secrets/uptight.env"; })
          ];
          postgresql15 = failedAssertions (evalWith [
            { services.uptight = hubBase // { database.createLocally = true; }; }
            hubPublicUrl
            ({ pkgs, ... }: { services.postgresql.package = pkgs.postgresql_15; })
          ]);
        };
        expected = {
          apiToken = 1;
          noToken = 1;
          createLocallyAndUrlFile = 1;
          configDirAndGit = 1;
          settingsConfigDir = 1;
          relative = 1;
          noDatabase = 1;
          noDatabaseMessage = true;
          databaseSources = [ 0 0 0 0 ];
          postgresql15 = [ "services.uptight.database.createLocally needs PostgreSQL 16 or newer (services.postgresql.package is 15.x)" ];
        };
      };

    testHubWarnings = {
      expr = lib.any (lib.hasInfix "world-readable")
        (uptightWarnings "services.uptight." (hub { settings.mcp.tokens = [ { name = "a"; token = "0123456789abcdef"; } ]; }))
        && lib.any (lib.hasInfix "world-readable")
        (uptightWarnings "services.uptight." (hub { settings.agents.enrollment_tokens = [ { name = "b"; token = "0123456789abcdef"; tags.env = "prod"; } ]; }))
        && lib.any (lib.hasInfix "settings.auth.web_tokens holds tokens")
        (uptightWarnings "services.uptight." (hub { settings.auth.web_tokens = [ { name = "web"; token = "0123456789abcdef0123456789abcdef"; } ]; }))
        && lib.any (lib.hasInfix "settings.auth.secret_key holds tokens")
        (uptightWarnings "services.uptight." (hub { settings.auth.secret_key = "x"; }))
        && uptightWarnings "services.uptight." (hub { settings.auth.mode = "header"; }) == [ ]
        && uptightWarnings "services.uptight." (hub { }) == [ ];
      expected = true;
    };

    # alert links follow uptight-web's publicUrl, as the .deb's server.yaml sets public_url
    testHubPublicUrl = {
      expr = {
        followsWeb = (evalWith [
          { services.uptight = hubBase; services.uptight-web = { enable = true; publicUrl = "https://uptight.example"; }; }
        ]).services.uptight.finalSettings.public_url;
        userWins = (evalWith [
          {
            services.uptight = hubBase // { settings.public_url = "https://alerts.example"; };
            services.uptight-web = { enable = true; publicUrl = "https://uptight.example"; };
          }
        ]).services.uptight.finalSettings.public_url;
        noWebUrl = (evalWith [ { services.uptight = hubBase; } ]).services.uptight.finalSettings ? public_url;
        # uptight-web's native default, http://localhost:<port>
        webDefault = (evalWith [
          { services.uptight = hubBase; services.uptight-web.enable = true; }
        ]).services.uptight.finalSettings.public_url;
        webDisabled = (evalWith [
          { services.uptight = hubBase; services.uptight-web.publicUrl = "https://uptight.example"; }
        ]).services.uptight.finalSettings ? public_url;
        hubAlone = (evalAlone [
          self.nixosModules.uptight
          { services.uptight = hubBase; }
        ]).services.uptight.finalSettings ? public_url;
      };
      expected = {
        followsWeb = "https://uptight.example";
        userWins = "https://alerts.example";
        noWebUrl = false;
        webDefault = "http://localhost:8091";
        webDisabled = false;
        hubAlone = false;
      };
    };

    # built-in sign-in is the default: the hub generates its secret key and the
    # relay token into its state directory, before the units that load them
    testHubNative =
      let
        config = hub { };
        keygen = config.systemd.services.uptight-keygen;
        named = hub { authSecretKeyFile = "/run/secrets/key"; webTokenFile = "/run/secrets/web"; };
        header = hub { settings.auth.mode = "header"; };
        hubDb = { services.uptight = hubBase // { databaseUrlFile = "/run/secrets/db"; }; };
      in
      {
        expr = {
          mode = config.services.uptight.finalSettings.auth.mode;
          loadCredential = lib.sort lib.lessThan (hubUnit config).serviceConfig.LoadCredential;
          keygen = {
            inherit (keygen) before requiredBy;
            inherit (keygen.serviceConfig) Type RemainAfterExit User Group StateDirectory UMask;
          };
          namedFiles = named.systemd.services ? uptight-keygen;
          settingsKey = (hub { settings.auth.secret_key = "\${secret:auth_key}"; }).services.uptight.authSecretKeyFile;
          settingsWebTokens = (hub {
            settings.auth.web_tokens = [ { name = "web"; token = "\${secret:web_token}"; } ];
          }).services.uptight.webTokenFile;
          header = {
            mode = header.services.uptight.finalSettings.auth.mode;
            keygen = header.systemd.services ? uptight-keygen;
            files = [ header.services.uptight.authSecretKeyFile header.services.uptight.webTokenFile ];
          };
          noPublicUrl = map (m: lib.head (lib.splitString " " m)) (failedAssertions (evalWith [ hubDb ]));
          headerNoPublicUrl = failedAssertions (evalWith [ hubDb { services.uptight.settings.auth.mode = "header"; } ]);
          noFiles = builtins.length (failedAssertions (evalWith [
            hubDb hubPublicUrl { services.uptight = { authSecretKeyFile = null; webTokenFile = null; }; }
          ]));
          cli = lib.any (p: (p.name or "") == "uptight-hub") config.environment.systemPackages;
          # no secret named at all: the hub generates all three, uptight-web
          # reads the relay token, and nothing asserts
          zeroSecrets =
            let
              zero = evalWith [
                { services.uptight = { enable = true; database.createLocally = true; }; services.uptight-web.enable = true; }
              ];
            in
            {
              hub = lib.sort lib.lessThan (hubUnit zero).serviceConfig.LoadCredential;
              web = (webUnit zero).serviceConfig.LoadCredential;
              keygenBefore = lib.sort lib.lessThan zero.systemd.services.uptight-keygen.before;
              failed = failedAssertions zero;
            };
        };
        expected = {
          mode = "native";
          loadCredential = [
            "api-token:/run/secrets/api"
            "auth-secret-key:/var/lib/uptight/auth-secret-key"
            "web-token:/var/lib/uptight/web-token"
          ];
          keygen = {
            before = [ "uptight.service" ];
            requiredBy = [ "uptight.service" ];
            Type = "oneshot";
            RemainAfterExit = true;
            User = "uptight";
            Group = "uptight";
            StateDirectory = "uptight";
            UMask = "0077";
          };
          namedFiles = false;
          settingsKey = null;
          settingsWebTokens = null;
          header = { mode = "header"; keygen = false; files = [ null null ]; };
          noPublicUrl = [ "services.uptight.settings.public_url" ];
          headerNoPublicUrl = [ ];
          noFiles = 2;
          cli = true;
          zeroSecrets = {
            hub = [
              "api-token:/var/lib/uptight/api-token"
              "auth-secret-key:/var/lib/uptight/auth-secret-key"
              "web-token:/var/lib/uptight/web-token"
            ];
            web = [ "web-token:/var/lib/uptight/web-token" ];
            keygenBefore = [ "uptight-web.service" "uptight.service" ];
            failed = [ ];
          };
        };
      };

    # a hub without uptight-web on the host checks its own plain-http public_url
    testHubAllowHttp =
      let
        lan = "http://192.168.1.10:8091";
        hubDb = extra: evalWith [
          { services.uptight = hubBase // { databaseUrlFile = "/run/secrets/db"; }; }
          { services.uptight = extra; }
        ];
        lanHub = extra: hubDb ({ settings.public_url = lan; } // extra);
        failed = failedAssertions (lanHub { });
        env = config: (hubUnit config).environment.UPTIGHT_WEB_ALLOW_HTTP or null;
        withWeb = web: evalWith [
          {
            services.uptight = hubBase // { databaseUrlFile = "/run/secrets/db"; };
            services.uptight-web = { enable = true; } // web;
          }
        ];
      in
      {
        expr = {
          count = builtins.length failed;
          message = lib.all (lib.hasPrefix "services.uptight.settings.public_url (${lan}) is plain http") failed;
          defaultOff = { allowHttp = (lanHub { }).services.uptight.allowHttp; env = env (lanHub { }); };
          allowed = { failed = failedAssertions (lanHub { allowHttp = true; }); env = env (lanHub { allowHttp = true; }); };
          # environmentFile may set UPTIGHT_WEB_ALLOW_HTTP=1
          environmentFile = failedAssertions (lanHub { environmentFile = "/run/secrets/uptight.env"; });
          header = failedAssertions (lanHub { settings.auth.mode = "header"; });
          https = failedAssertions (hubDb { settings.public_url = "https://uptight.example"; });
          loopback = map (url: failedAssertions (hubDb { settings.public_url = url; })) [
            "http://localhost:8091" "http://LOCALHOST:8091" "http://uptight.localhost" "http://127.0.0.2:8091" "http://[::1]:8091"
          ];
          upperCase = builtins.length (failedAssertions (hubDb { settings.public_url = "HTTP://10.0.0.5:8091"; }));
          # follows uptight-web on the same host
          followsWeb = (withWeb { listen = "0.0.0.0:8091"; publicUrl = lan; allowHttp = true; }).services.uptight.allowHttp;
          webOff = (withWeb { }).services.uptight.allowHttp;
          webOffEnv = env (withWeb { });
          hubAlone = (evalAlone [
            self.nixosModules.uptight
            { services.uptight = hubBase // { databaseUrlFile = "/run/secrets/db"; settings.public_url = lan; allowHttp = true; }; }
          ]).systemd.services.uptight.environment.UPTIGHT_WEB_ALLOW_HTTP;
        };
        expected = {
          count = 1;
          message = true;
          defaultOff = { allowHttp = false; env = null; };
          allowed = { failed = [ ]; env = "1"; };
          environmentFile = [ ];
          header = [ ];
          https = [ ];
          loopback = [ [ ] [ ] [ ] [ ] [ ] ];
          upperCase = 1;
          followsWeb = true;
          webOff = false;
          webOffEnv = null;
          hubAlone = "1";
        };
      };

    # `sudo uptight-hub` reads environmentFile as systemd does, never sourcing
    # it as root (the parser itself runs in the check's build, below)
    testHubCliEnvFile =
      let
        cliText = config: (lib.findFirst (p: (p.name or "") == "uptight-hub") null
          config.environment.systemPackages).text;
        withFile = cliText (hub { environmentFile = "/run/secrets/x.env"; });
        withoutFile = cliText (hub { });
        ordered = cliText (hub { environmentFile = "/run/secrets/x.env"; allowHttp = true; });
        # a occurs in text before the first b
        before = a: b: text: lib.hasInfix b text && lib.hasInfix a (lib.head (lib.splitString b text));
        lines = lib.splitString "\n" withFile;
      in
      {
        expr = {
          parser = lib.hasInfix (uptightLib.envFileText (lib.escapeShellArg "/run/secrets/x.env")) withFile;
          sourced = lib.any (l: builtins.match "[[:space:]]*(\\.|source)[[:space:]].*x\\.env.*" l != null) lines;
          setA = lib.hasInfix "set -a" withFile;
          readsFile = lib.hasInfix "done < ${lib.escapeShellArg "/run/secrets/x.env"}\n" withFile;
          noFile = lib.hasInfix "_uptight_env_" withoutFile;
          # the unit's order: Environment=, then EnvironmentFile=, then the
          # credentials (the order itself runs in the check's build, below)
          order = before "export UPTIGHT_WEB_ALLOW_HTTP=" "_uptight_env_line" ordered
            && before "done < " "export UPTIGHT_API_TOKEN=" ordered
            && before "exec " "export UPTIGHT_API_TOKEN=" ordered == false;
        };
        expected = { parser = true; sourced = false; setA = false; readsFile = true; noFile = false; order = true; };
      };

    testHubFirewall = {
      expr = lib.elem 9000 (hub { openFirewall = true; settings.listen = "0.0.0.0:9000"; })
        .networking.firewall.allowedTCPPorts;
      expected = true;
    };

    testWebEnvironment =
      let
        env = (webUnit (web { })).environment;
        headerEnv = (webUnit (web { auth = "header"; })).environment;
      in
      {
        expr = {
          set = lib.getAttrs [
            "NODE_ENV" "UPTIGHT_API_URL" "UPTIGHT_WEB_LISTEN" "UPTIGHT_WEB_IDENTITY_HEADER" "UPTIGHT_WEB_AUTH"
            "UPTIGHT_WEB_PUBLIC_URL"
          ] env;
          unset = lib.filter (n: env ? ${n}) [
            "UPTIGHT_WEB_STATUS_LISTEN" "UPTIGHT_WEB_DEFAULT_USER" "UPTIGHT_API_TOKEN" "UPTIGHT_WEB_ALLOW_HTTP"
          ];
          headerUnset = lib.filter (n: headerEnv ? ${n}) [ "UPTIGHT_WEB_PUBLIC_URL" ];
          # always set: uptight-web treats an unset UPTIGHT_WEB_AUTH as native
          headerAuth = headerEnv.UPTIGHT_WEB_AUTH or null;
          nativeAuth = (webUnit (web { auth = "native"; })).environment.UPTIGHT_WEB_AUTH or null;
          optional = lib.getAttrs [
            "UPTIGHT_WEB_PUBLIC_URL" "UPTIGHT_WEB_STATUS_LISTEN" "UPTIGHT_WEB_DEFAULT_USER" "UPTIGHT_WEB_ALLOW_HTTP" "EXTRA"
          ]
            (webUnit (web {
              publicUrl = "https://uptight.example";
              statusListen = "127.0.0.1:8092";
              defaultUser = "ops";
              allowHttp = true;
              extraEnvironment.EXTRA = "1";
            })).environment;
        };
        expected = {
          set = {
            NODE_ENV = "production";
            UPTIGHT_API_URL = "http://127.0.0.1:8090";
            UPTIGHT_WEB_LISTEN = "127.0.0.1:8091";
            UPTIGHT_WEB_IDENTITY_HEADER = "X-Forwarded-User";
            # built-in sign-in by default, at localhost while listen is loopback
            UPTIGHT_WEB_AUTH = "native";
            UPTIGHT_WEB_PUBLIC_URL = "http://localhost:8091";
          };
          unset = [ ];
          headerUnset = [ ];
          headerAuth = "header";
          nativeAuth = "native";
          optional = {
            UPTIGHT_WEB_PUBLIC_URL = "https://uptight.example";
            UPTIGHT_WEB_STATUS_LISTEN = "127.0.0.1:8092";
            UPTIGHT_WEB_DEFAULT_USER = "ops";
            UPTIGHT_WEB_ALLOW_HTTP = "1";
            EXTRA = "1";
          };
        };
      };

    # native (the default): uptight-web reads the relay token the hub on the
    # same host generates, and the hub follows uptight-web's auth. Header mode
    # keeps the hub's API token, as before.
    testWebTokenDefaultsToHub =
      let
        hubDb = hubBase // { databaseUrlFile = "/run/secrets/db"; };
        config = evalWith [ { services.uptight = hubDb; services.uptight-web.enable = true; } ];
        unit = webUnit config;
        header = evalWith [ { services.uptight = hubDb; services.uptight-web = { enable = true; auth = "header"; }; } ];
        lanHttp = evalWith [
          {
            services.uptight = hubDb;
            services.uptight-web = {
              enable = true;
              listen = "0.0.0.0:8091";
              publicUrl = "http://192.168.1.10:8091";
              allowHttp = true;
            };
          }
        ];
      in
      {
        expr = {
          loadCredential = unit.serviceConfig.LoadCredential;
          afterHub = lib.elem "uptight.service" unit.after;
          afterKeygen = lib.elem "uptight-web.service" config.systemd.services.uptight-keygen.before;
          script = lib.hasInfix "uptight-web-start" (toString unit.serviceConfig.ExecStart);
          failed = failedAssertions config;
          header = {
            loadCredential = (webUnit header).serviceConfig.LoadCredential;
            mode = header.services.uptight.finalSettings.auth.mode;
            failed = failedAssertions header;
          };
          lanHttp = {
            hubAllowHttp = (hubUnit lanHttp).environment.UPTIGHT_WEB_ALLOW_HTTP or null;
            failed = failedAssertions lanHttp;
          };
        };
        expected = {
          loadCredential = [ "web-token:/var/lib/uptight/web-token" ];
          afterHub = true;
          afterKeygen = true;
          script = true;
          failed = [ ];
          header = {
            loadCredential = [ "api-token:/run/secrets/api" ];
            mode = "header";
            failed = [ ];
          };
          lanHttp = { hubAllowHttp = "1"; failed = [ ]; };
        };
      };

    # with a relay token on the hub, uptight-web on the same host sends it and
    # never gets the hub's API token
    testWebRelayTokenDefaultsToHub =
      let
        config = evalWith [
          {
            services.uptight = hubBase // { webTokenFile = "/run/secrets/web"; databaseUrlFile = "/run/secrets/db"; };
            services.uptight-web.enable = true;
          }
        ];
      in
      {
        expr = {
          loadCredential = (webUnit config).serviceConfig.LoadCredential;
          apiTokenFile = config.services.uptight-web.apiTokenFile;
          hubKeepsApiToken = lib.elem "api-token:/run/secrets/api" (hubUnit config).serviceConfig.LoadCredential;
          failed = failedAssertions config;
        };
        expected = {
          loadCredential = [ "web-token:/run/secrets/web" ];
          apiTokenFile = null;
          hubKeepsApiToken = true;
          failed = [ ];
        };
      };

    testWebRelayTokenAlone = {
      expr = let config = evalWith [ { services.uptight-web = { enable = true; webTokenFile = "/run/secrets/web"; }; } ]; in {
        loadCredential = (webUnit config).serviceConfig.LoadCredential;
        failed = failedAssertions config;
      };
      expected = { loadCredential = [ "web-token:/run/secrets/web" ]; failed = [ ]; };
    };

    testWebApiUrlFollowsHub = {
      expr = (webUnit (evalWith [
        { services.uptight = hubBase // { settings.listen = "127.0.0.1:9000"; }; services.uptight-web.enable = true; }
      ])).environment.UPTIGHT_API_URL;
      expected = "http://127.0.0.1:9000";
    };

    testWebUnit =
      let config = web { };
      in {
        expr = {
          serviceConfig = lib.getAttrs [
            "DynamicUser" "NoNewPrivileges" "ProtectSystem" "UnsetEnvironment" "Restart"
            "RestartSec" "RestartPreventExitStatus" "SyslogIdentifier"
          ] (webUnit config).serviceConfig;
          wantedBy = (webUnit config).wantedBy;
          warnings = uptightWarnings "services.uptight-web" config;
          environmentFile = (webUnit (web { environmentFile = "/run/secrets/web.env"; })).serviceConfig.EnvironmentFile;
        };
        expected = {
          serviceConfig = {
            DynamicUser = true;
            NoNewPrivileges = true;
            ProtectSystem = "strict";
            UnsetEnvironment = [ "NEW_RELIC_LICENSE" "SFL_USE_SYSLOG" ];
            Restart = "always";
            RestartSec = 5;
            RestartPreventExitStatus = 78;
            SyslogIdentifier = "uptight-web";
          };
          wantedBy = [ "multi-user.target" ];
          warnings = [ ];
          environmentFile = [ "/run/secrets/web.env" ];
        };
      };

    # the non-loopback warning is for header mode, which has no sign-in
    testWebFirewall =
      let
        config = web { auth = "header"; listen = "0.0.0.0:8091"; statusListen = "0.0.0.0:8092"; openFirewall = true; };
        warnings = uptightWarnings "services.uptight-web" config;
      in
      {
        expr = {
          ports = lib.all (p: lib.elem p config.networking.firewall.allowedTCPPorts) [ 8091 8092 ];
          count = builtins.length warnings;
          notLoopback = lib.all (lib.hasPrefix "services.uptight-web.listen (0.0.0.0:8091) is not loopback") warnings;
          native = uptightWarnings "services.uptight-web"
            (web { listen = "0.0.0.0:8091"; publicUrl = "https://uptight.example"; });
        };
        expected = { ports = true; count = 1; notLoopback = true; native = [ ]; };
      };

    testWebAssertions =
      let
        noToken = failedAssertions (evalWith [ { services.uptight-web.enable = true; } ]);
        sameListen = failedAssertions (web { statusListen = "127.0.0.1:8091"; });
        tokenInEnv = failedAssertions (web { extraEnvironment.UPTIGHT_API_TOKEN = "x"; });
        relayInEnv = failedAssertions (web { extraEnvironment.UPTIGHT_WEB_TOKEN = "x"; });
        relativeRelay = failedAssertions (web { webTokenFile = "web-token"; });
        apiTokenOnly = extra: failedAssertions (web ({ webTokenFile = null; apiTokenFile = "/run/secrets/api"; } // extra));
        noPublicUrl = failedAssertions (web { listen = "0.0.0.0:8091"; });
        lanHttp = extra: failedAssertions (web ({ listen = "0.0.0.0:8091"; publicUrl = "http://192.168.1.10:8091"; } // extra));
      in
      {
        expr = {
          noToken = builtins.length noToken;
          sameListen = builtins.length sameListen;
          mustDiffer = lib.all (lib.hasInfix "must differ") sameListen;
          tokenInEnv = builtins.length tokenInEnv;
          relayInEnv = builtins.length relayInEnv;
          relativeRelay = builtins.length relativeRelay;
          # the API token is enough in header mode only
          apiTokenNative = builtins.length (apiTokenOnly { });
          apiTokenHeader = apiTokenOnly { auth = "header"; };
          noPublicUrl = map (m: lib.head (lib.splitString " " m)) noPublicUrl;
          lanHttp = builtins.length (lanHttp { });
          plainHttp = lib.all (lib.hasInfix "plain http") (lanHttp { });
          lanHttpAllowed = lanHttp { allowHttp = true; };
          loopbackHttp = failedAssertions (web { publicUrl = "http://127.0.0.1:8091"; });
        };
        expected = {
          noToken = 1;
          sameListen = 1;
          mustDiffer = true;
          tokenInEnv = 1;
          relayInEnv = 1;
          relativeRelay = 1;
          apiTokenNative = 1;
          apiTokenHeader = [ ];
          noPublicUrl = [ "services.uptight-web.publicUrl" ];
          lanHttp = 1;
          plainHttp = true;
          lanHttpAllowed = [ ];
          loopbackHttp = [ ];
        };
      };

    testWebAloneEvaluates = {
      expr = (evalAlone [
        self.nixosModules.uptight-web
        { services.uptight-web = { enable = true; apiTokenFile = "/run/secrets/api"; }; }
      ]).systemd.services.uptight-web.after;
      expected = [ "network-online.target" ];
    };

    testDoubleImport = {
      expr = (evalAlone [
        self.nixosModules.default
        self.nixosModules.uptight-agent
        { services.uptight-agent.enable = true; }
      ]).systemd.services.uptight-agent.wantedBy;
      expected = [ "multi-user.target" ];
    };
  };

  failures = lib.runTests tests;
  n = builtins.length (builtins.attrNames tests);

  # uptight-hub's environment file parser, run for real: values stay literal,
  # nothing in the file is executed (it runs as root) and only UPTIGHT_*
  # names are exported
  envFileVars = [ "PLAIN" "QUOTED" "SINGLE" "EXPORTED" "SPACED" "DOLLAR" "SUBST" "BACKTICK" "MISMATCH" "EMPTY" "EMPTYQ" "INNER" "EQ" "LAST" ];
  envFileCheck = pkgs.writeText "uptight-env-file-check.sh" (''
    _orig_path="$PATH"
  '' + uptightLib.envFileText "\"$1\"" + ''
    for v in ${lib.concatMapStringsSep " " (v: "UPTIGHT_${v}") envFileVars} \
      LD_PRELOAD LD_LIBRARY_PATH GCONV_PATH uptight_lower UPTIGHTX; do
      printf '%s=[%s]\n' "$v" "''${!v-unset}"
    done
    if [ "$PATH" = "$_orig_path" ]; then echo "PATH=[kept]"; else echo "PATH=[$PATH]"; fi
  '');
  # the wrapper's whole environment, run for real in the unit's order:
  # Environment=, then EnvironmentFile= over it, then the credentials over
  # both (an ifUnset one yields)
  hubEnvCheck = pkgs.writeText "uptight-hub-env-check.sh" (uptightLib.hubEnvText {
    environment = { UPTIGHT_O_ENV = "environment"; UPTIGHT_O_ENV_ONLY = "environment"; UPTIGHT_O_CRED = "environment"; };
    environmentFile = "order.env";
    credentials = [
      { env = "UPTIGHT_O_CRED"; id = "c"; file = "cred"; }
      { env = "UPTIGHT_O_GEN"; id = "g"; file = "gen"; ifUnset = true; }
      { env = "UPTIGHT_O_GEN_UNSET"; id = "u"; file = "gen"; ifUnset = true; }
      { env = "UPTIGHT_O_NULL"; id = "n"; file = null; }
    ];
  } + ''
    for v in UPTIGHT_O_ENV UPTIGHT_O_ENV_ONLY UPTIGHT_O_FILE UPTIGHT_O_CRED UPTIGHT_O_GEN UPTIGHT_O_GEN_UNSET UPTIGHT_O_NULL; do
      printf '%s=[%s]\n' "$v" "''${!v-unset}"
    done
  '');
  envFileCheckScript = ''
    mkdir envtest
    cd envtest
    cat > test.env <<'EOF'
    # comment $(touch pwned)
    ; comment

    UPTIGHT_PLAIN=plain
    UPTIGHT_QUOTED="a b"
    UPTIGHT_SINGLE='c d'
    export UPTIGHT_EXPORTED=yes
      UPTIGHT_SPACED  =  e f  
    UPTIGHT_DOLLAR=$HOME
    UPTIGHT_SUBST=$(touch pwned)
    UPTIGHT_BACKTICK=`touch pwned`
    touch pwned
    UPTIGHT_MISMATCH="g'
    UPTIGHT_EMPTY=
    UPTIGHT_EMPTYQ=""
    UPTIGHT_INNER=h"i"j
    UPTIGHT_EQ=k=l
    1BAD=x
    BAD-NAME=x
    LD_PRELOAD=/nonexistent/pwned.so
    export LD_LIBRARY_PATH=/nonexistent
    GCONV_PATH=/nonexistent
    PATH=/nonexistent
    uptight_lower=x
    UPTIGHTX=x
    EOF
    printf 'UPTIGHT_LAST=last' >> test.env
    cat > want <<'EOF'
    UPTIGHT_PLAIN=[plain]
    UPTIGHT_QUOTED=[a b]
    UPTIGHT_SINGLE=[c d]
    UPTIGHT_EXPORTED=[yes]
    UPTIGHT_SPACED=[e f]
    UPTIGHT_DOLLAR=[$HOME]
    UPTIGHT_SUBST=[$(touch pwned)]
    UPTIGHT_BACKTICK=[`touch pwned`]
    UPTIGHT_MISMATCH=["g']
    UPTIGHT_EMPTY=[]
    UPTIGHT_EMPTYQ=[]
    UPTIGHT_INNER=[h"i"j]
    UPTIGHT_EQ=[k=l]
    UPTIGHT_LAST=[last]
    LD_PRELOAD=[unset]
    LD_LIBRARY_PATH=[unset]
    GCONV_PATH=[unset]
    uptight_lower=[unset]
    UPTIGHTX=[unset]
    PATH=[kept]
    EOF
    unset LD_PRELOAD LD_LIBRARY_PATH GCONV_PATH
    ${pkgs.runtimeShell} ${envFileCheck} test.env > got 2> stderr
    if ! diff -u want got >&2 || [ -e pwned ] \
      || [ "$(grep -c 'invalid variable name' stderr)" != 2 ] \
      || [ "$(grep -c 'without =' stderr)" != 1 ] \
      || [ "$(grep -c 'only UPTIGHT_' stderr)" != 6 ]; then
      echo "uptight module-eval: uptight-hub's environment file parser read test.env wrongly" >&2
      cat stderr >&2
      exit 1
    fi
    if ${pkgs.runtimeShell} ${envFileCheck} missing.env > /dev/null 2>&1; then
      echo "uptight module-eval: uptight-hub's environment file parser accepted a missing file" >&2
      exit 1
    fi

    cat > order.env <<'EOF'
    UPTIGHT_O_ENV=file
    UPTIGHT_O_FILE=file
    UPTIGHT_O_CRED=file
    UPTIGHT_O_GEN=file
    EOF
    printf 'cred\n' > cred
    printf 'gen\n' > gen
    cat > want <<'EOF'
    UPTIGHT_O_ENV=[file]
    UPTIGHT_O_ENV_ONLY=[environment]
    UPTIGHT_O_FILE=[file]
    UPTIGHT_O_CRED=[cred]
    UPTIGHT_O_GEN=[file]
    UPTIGHT_O_GEN_UNSET=[gen]
    UPTIGHT_O_NULL=[unset]
    EOF
    if ! ${pkgs.runtimeShell} ${hubEnvCheck} > got 2> stderr || ! diff -u want got >&2; then
      echo "uptight module-eval: uptight-hub sets the hub's environment in the wrong order" >&2
      cat stderr >&2
      exit 1
    fi
    cd ..
  '';
in
# failure values hold store paths of x86_64-linux derivations (configFile, ExecStart);
# keeping their context would make the darwin check depend on Linux builds
# ("required system x86_64-linux") instead of printing the failure list
pkgs.runCommand "uptight-module-eval"
{
  failuresJson = builtins.unsafeDiscardStringContext (builtins.toJSON failures);
  passAsFile = [ "failuresJson" ];
}
  (envFileCheckScript + (if failures == [ ] then ''
    echo "${toString n} tests passed" > $out
  '' else ''
    echo "uptight module-eval: ${toString (builtins.length failures)} of ${toString n} tests failed:" >&2
    cat "$failuresJsonPath" >&2
    echo >&2
    exit 1
  ''))
