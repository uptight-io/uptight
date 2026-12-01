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
    { env = "D"; id = "d"; file = "/s/d"; path = true; }
  ];
  # the public_url table central (ParsePublicURL) and uptight-web are tested
  # against; plainHttpOffHost must agree with its transport column
  publicUrlFixture = builtins.fromJSON (builtins.readFile ../../web/test/fixtures/public_urls.json);
  publicUrlRows =
    if builtins.isList publicUrlFixture then publicUrlFixture
    else publicUrlFixture.cases or publicUrlFixture.rows;
  # the http URLs central accepts, and whether each needs auth.allow_http
  httpRows = lib.filter (r: (r.ok or false) && lib.hasPrefix "http://" (lib.toLower r.input)) publicUrlRows;

  # every assertion message (the removed-option ones start "The option")
  allAssertions = config: map (a: a.message) (lib.filter (a: !a.assertion) config.assertions);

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
        # a path credential names the credential's file
        exportsDPath = lib.elem ''export D="$CREDENTIALS_DIRECTORY/d"'' scriptLines;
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
        exportsDPath = true;
        lastLine = "exec /bin/x run";
        loadCredentials = [ "a:/s/a" "c:/s/c" "d:/s/d" ];
        keygen = [ "if [ ! -s /s/k ]; then" "  gen > /s/k.tmp" "  mv /s/k.tmp /s/k" "fi" ];
        urlHosts = [ "uptight.example.com" "localhost" "::1" "10.0.0.5" ];
        plainHttp = [ false false false false false true true ];
        ports = [ 8091 8092 ];
        loopback = [ true true true false false false ];
      };
    };

    # every http URL central accepts in web/test/fixtures/public_urls.json:
    # the cases where Nix disagrees with central's transport (none; a stricter
    # Nix would only refuse at eval what the hub accepts)
    testPlainHttpPublicUrlFixture = {
      expr = {
        disagree = map (r: r.input) (lib.filter
          (r: uptightLib.plainHttpOffHost r.input != (r.transport == "plain_http"))
          httpRows);
        # the table really has both kinds of case
        cases = builtins.length httpRows > 10;
        both = lib.any (r: r.transport == "plain_http") httpRows && lib.any (r: r.transport == "localhost") httpRows;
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

    # alert and sign-in links: http://localhost:<port> while uptight-web runs
    # on this host on a loopback address, as the .deb's server.yaml
    testHubPublicUrl =
      let
        hubDb = hubBase // { databaseUrlFile = "/run/secrets/db"; };
        withWeb = web: evalWith [ { services.uptight = hubDb; services.uptight-web = { enable = true; } // web; } ];
        lan = withWeb { listen = "0.0.0.0:8091"; };
      in
      {
        expr = {
          webDefault = (withWeb { }).services.uptight.finalSettings.public_url;
          webPort = (withWeb { listen = "127.0.0.1:9000"; }).services.uptight.finalSettings.public_url;
          userWins = (evalWith [
            {
              services.uptight = hubDb // { settings.public_url = "https://alerts.example"; };
              services.uptight-web.enable = true;
            }
          ]).services.uptight.finalSettings.public_url;
          noWeb = (evalWith [ { services.uptight = hubDb; } ]).services.uptight.finalSettings ? public_url;
          # a LAN listen address: no default, and the assertion names https
          lan = {
            set = lan.services.uptight.finalSettings ? public_url;
            failed = failedAssertions lan;
          };
          lanHttps = failedAssertions (evalWith [
            {
              services.uptight = hubDb // { settings.public_url = "https://central.lan:8091"; };
              services.uptight-web = { enable = true; listen = "0.0.0.0:8091"; };
            }
          ]);
          hubAlone = (evalAlone [
            self.nixosModules.uptight
            { services.uptight = hubBase; }
          ]).services.uptight.finalSettings ? public_url;
        };
        expected = {
          webDefault = "http://localhost:8091";
          webPort = "http://localhost:9000";
          userWins = "https://alerts.example";
          noWeb = false;
          lan = {
            set = false;
            failed = [
              "services.uptight.settings.public_url must be set in native mode (settings.auth.mode = \"native\", the default): uptight-web's address in the browser, such as https://<this host's name or address>:8091, where uptight-web serves https itself (services.uptight-web.listen = \"0.0.0.0:8091\"). It defaults to http://localhost:8091 only while uptight-web runs on this host on a loopback address"
            ];
          };
          lanHttps = [ ];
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

    # a plain-http public_url on a LAN host needs settings.auth.allow_http,
    # which the hub reads itself (no environment variable any more)
    testHubAllowHttp =
      let
        lan = "http://192.168.1.10:8091";
        hubDb = extra: evalWith [
          { services.uptight = hubBase // { databaseUrlFile = "/run/secrets/db"; }; }
          { services.uptight = extra; }
        ];
        lanHub = extra: hubDb (lib.recursiveUpdate { settings.public_url = lan; } extra);
        failed = failedAssertions (lanHub { });
        env = config: (hubUnit config).environment.UPTIGHT_WEB_ALLOW_HTTP or null;
        removed = allAssertions (lanHub { allowHttp = true; });
      in
      {
        expr = {
          count = builtins.length failed;
          message = lib.all (lib.hasPrefix "services.uptight.settings.public_url (${lan}) is plain http") failed;
          names = lib.all (lib.hasInfix "settings.auth.allow_http = true") failed;
          allowed = failedAssertions (lanHub { settings.auth.allow_http = true; });
          # UPTIGHT_WEB_ALLOW_HTTP in environmentFile no longer counts
          environmentFile = builtins.length (failedAssertions (lanHub { environmentFile = "/run/secrets/uptight.env"; }));
          header = failedAssertions (lanHub { settings.auth.mode = "header"; });
          https = failedAssertions (hubDb { settings.public_url = "https://uptight.example"; });
          loopback = map (url: failedAssertions (hubDb { settings.public_url = url; })) [
            "http://localhost:8091" "http://LOCALHOST:8091" "http://uptight.localhost" "http://127.0.0.2:8091" "http://[::1]:8091"
          ];
          upperCase = builtins.length (failedAssertions (hubDb { settings.public_url = "HTTP://10.0.0.5:8091"; }));
          noEnv = env (lanHub { settings.auth.allow_http = true; });
          renderedAllowHttp = (lanHub { settings.auth.allow_http = true; }).services.uptight.finalSettings.auth.allow_http;
          # the removed option says where it went
          removedOption = lib.any (m: lib.hasInfix "services.uptight.allowHttp" m && lib.hasInfix "settings.auth.allow_http" m) removed;
        };
        expected = {
          count = 1;
          message = true;
          names = true;
          allowed = [ ];
          environmentFile = 1;
          header = [ ];
          https = [ ];
          loopback = [ [ ] [ ] [ ] [ ] [ ] ];
          upperCase = 1;
          noEnv = null;
          renderedAllowHttp = true;
          removedOption = true;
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
          # the unit's order: EnvironmentFile=, then the credentials (the
          # order itself runs in the check's build, below); the hub's unit
          # sets no Environment= of its own any more
          order = before "done < " "export UPTIGHT_API_TOKEN=" withFile
            && before "exec " "export UPTIGHT_API_TOKEN=" withFile == false
            && !(lib.hasInfix "UPTIGHT_WEB_ALLOW_HTTP" withFile);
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
      in
      {
        expr = {
          set = lib.getAttrs [ "NODE_ENV" "UPTIGHT_API_URL" "UPTIGHT_WEB_LISTEN" "UPTIGHT_WEB_TLS" ] env;
          # the hub decides these now
          unset = lib.filter (n: env ? ${n}) [
            "UPTIGHT_WEB_STATUS_LISTEN" "UPTIGHT_WEB_AUTH" "UPTIGHT_WEB_PUBLIC_URL" "UPTIGHT_WEB_ALLOW_HTTP"
            "UPTIGHT_WEB_IDENTITY_HEADER" "UPTIGHT_WEB_DEFAULT_USER" "UPTIGHT_API_TOKEN" "UPTIGHT_WEB_TLS_CERT"
          ];
          optional = lib.getAttrs [ "UPTIGHT_WEB_STATUS_LISTEN" "UPTIGHT_WEB_TLS" "EXTRA" ]
            (webUnit (web {
              statusListen = "127.0.0.1:8092";
              tls = "off";
              extraEnvironment.EXTRA = "1";
            })).environment;
        };
        expected = {
          set = {
            NODE_ENV = "production";
            UPTIGHT_API_URL = "http://127.0.0.1:8090";
            UPTIGHT_WEB_LISTEN = "127.0.0.1:8091";
            UPTIGHT_WEB_TLS = "auto";
          };
          unset = [ ];
          optional = {
            UPTIGHT_WEB_STATUS_LISTEN = "127.0.0.1:8092";
            UPTIGHT_WEB_TLS = "off";
            EXTRA = "1";
          };
        };
      };

    # uptight-web reads the relay token the hub on the same host generates,
    # in either mode; the hub's mode is the hub's setting
    testWebTokenDefaultsToHub =
      let
        hubDb = hubBase // { databaseUrlFile = "/run/secrets/db"; };
        config = evalWith [ { services.uptight = hubDb; services.uptight-web.enable = true; } ];
        unit = webUnit config;
        header = evalWith [
          { services.uptight = hubDb // { settings.auth.mode = "header"; }; services.uptight-web.enable = true; }
        ];
        lanHttp = evalWith [
          {
            services.uptight = hubDb // {
              settings.public_url = "http://192.168.1.10:8091";
              settings.auth.allow_http = true;
            };
            services.uptight-web = { enable = true; listen = "0.0.0.0:8091"; };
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
            hubWebToken = lib.elem "web-token:/var/lib/uptight/web-token" (hubUnit header).serviceConfig.LoadCredential;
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
            loadCredential = [ "web-token:/var/lib/uptight/web-token" ];
            hubWebToken = true;
            mode = "header";
            failed = [ ];
          };
          lanHttp = { hubAllowHttp = null; failed = [ ]; };
        };
      };

    # with a relay token on the hub, uptight-web on the same host sends it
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
          hubKeepsApiToken = lib.elem "api-token:/run/secrets/api" (hubUnit config).serviceConfig.LoadCredential;
          failed = failedAssertions config;
        };
        expected = {
          loadCredential = [ "web-token:/run/secrets/web" ];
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

    # built-in https with your own certificate: credentials, passed by name
    testWebTlsFiles =
      let
        config = web { tlsCertFile = "/var/lib/acme/u/fullchain.pem"; tlsKeyFile = "/var/lib/acme/u/key.pem"; };
        unit = webUnit config;
      in
      {
        expr = {
          loadCredential = lib.sort lib.lessThan unit.serviceConfig.LoadCredential;
          # the start script exports the credential's file name, not its contents
          script = uptightLib.startScriptText {
            exec = "x";
            credentials = [
              { env = "UPTIGHT_WEB_TLS_CERT"; id = "tls-cert"; file = "/c"; path = true; }
            ];
          };
          inEnvironment = unit.environment ? UPTIGHT_WEB_TLS_CERT;
          failed = failedAssertions config;
        };
        expected = {
          loadCredential = [
            "tls-cert:/var/lib/acme/u/fullchain.pem"
            "tls-key:/var/lib/acme/u/key.pem"
            "web-token:/run/secrets/web"
          ];
          script = "export UPTIGHT_WEB_TLS_CERT=\"$CREDENTIALS_DIRECTORY/tls-cert\"\nexec x\n";
          inEnvironment = false;
          failed = [ ];
        };
      };

    # the options that moved to the hub are removed, each naming its new place
    testWebRemovedOptions =
      let
        names = [ "auth" "publicUrl" "allowHttp" "apiTokenFile" "identityHeader" "defaultUser" ];
        values = {
          auth = "header";
          publicUrl = "https://u.example";
          allowHttp = true;
          apiTokenFile = "/run/secrets/api";
          identityHeader = "X-User";
          defaultUser = "ops";
        };
        messages = name: allAssertions (web { ${name} = values.${name}; });
      in
      {
        expr = map
          (name: lib.any (m: lib.hasInfix "services.uptight-web.${name}" m
            && (lib.hasInfix "services.uptight." m || lib.hasInfix "webTokenFile" m)) (messages name))
          names;
        expected = map (_: true) names;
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
            "RestartSec" "RestartPreventExitStatus" "SyslogIdentifier" "StateDirectory" "StateDirectoryMode"
          ] (webUnit config).serviceConfig;
          # LoadCredential= copies are taken at start: a reload must restart
          execReload = (webUnit config).serviceConfig ? ExecReload;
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
            StateDirectory = "uptight-web";
            StateDirectoryMode = "0700";
          };
          execReload = false;
          wantedBy = [ "multi-user.target" ];
          warnings = [ ];
          environmentFile = [ "/run/secrets/web.env" ];
        };
      };

    # the non-loopback warning is for a header-mode hub on this host, which
    # signs nobody in, unless its proxy_addrs limit who may reach uptight-web
    testWebFirewall =
      let
        hubDb = hubBase // { databaseUrlFile = "/run/secrets/db"; };
        withHub = hub: webExtra: evalWith [
          { services.uptight = hubDb // hub; services.uptight-web = { enable = true; } // webExtra; }
        ];
        lanWeb = { listen = "0.0.0.0:8091"; statusListen = "0.0.0.0:8092"; openFirewall = true; };
        header = withHub { settings.auth.mode = "header"; } lanWeb;
        warnings = uptightWarnings "services.uptight-web" header;
      in
      {
        expr = {
          ports = lib.all (p: lib.elem p header.networking.firewall.allowedTCPPorts) [ 8091 8092 ];
          count = builtins.length warnings;
          notLoopback = lib.all (lib.hasPrefix "services.uptight-web.listen (0.0.0.0:8091) is not loopback") warnings;
          proxyAddrs = uptightWarnings "services.uptight-web"
            (withHub { settings.auth = { mode = "header"; header.proxy_addrs = [ "10.0.0.5" ]; }; } lanWeb);
          native = uptightWarnings "services.uptight-web"
            (withHub { settings.public_url = "https://central.lan:8091"; } lanWeb);
          # no hub on this host: its mode is not known here
          alone = uptightWarnings "services.uptight-web" (web lanWeb);
        };
        expected = { ports = true; count = 1; notLoopback = true; proxyAddrs = [ ]; native = [ ]; alone = [ ]; };
      };

    testWebAssertions =
      let
        noToken = failedAssertions (evalWith [ { services.uptight-web.enable = true; } ]);
        sameListen = failedAssertions (web { statusListen = "127.0.0.1:8091"; });
        relayInEnv = failedAssertions (web { extraEnvironment.UPTIGHT_WEB_TOKEN = "x"; });
        relativeRelay = failedAssertions (web { webTokenFile = "web-token"; });
        moved = failedAssertions (web { extraEnvironment = { UPTIGHT_WEB_PROXY_ADDRS = "127.0.0.1"; UPTIGHT_API_TOKEN = "x"; }; });
        certOnly = failedAssertions (web { tlsCertFile = "/c"; });
        tlsOff = failedAssertions (web { tls = "off"; tlsCertFile = "/c"; tlsKeyFile = "/k"; });
        relativeCert = failedAssertions (web { tlsCertFile = "c"; tlsKeyFile = "/k"; });
      in
      {
        expr = {
          noToken = builtins.length noToken;
          sameListen = builtins.length sameListen;
          mustDiffer = lib.all (lib.hasInfix "must differ") sameListen;
          relayInEnv = builtins.length relayInEnv;
          relativeRelay = builtins.length relativeRelay;
          moved = map (m: lib.head (lib.splitString " which" m)) moved;
          certOnly = map (m: lib.head (lib.splitString " " m)) certOnly;
          tlsOff = map (m: lib.head (lib.splitString " " m)) tlsOff;
          relativeCert = map (m: lib.head (lib.splitString " " m)) relativeCert;
          # LAN listen and plain http are the hub's business now
          lan = failedAssertions (web { listen = "0.0.0.0:8091"; });
        };
        expected = {
          noToken = 1;
          sameListen = 1;
          mustDiffer = true;
          relayInEnv = 1;
          relativeRelay = 1;
          moved = [ "services.uptight-web.extraEnvironment sets UPTIGHT_WEB_PROXY_ADDRS, UPTIGHT_API_TOKEN," ];
          certOnly = [ "services.uptight-web.tlsCertFile" ];
          tlsOff = [ "services.uptight-web.tls" ];
          relativeCert = [ "services.uptight-web.tlsCertFile" ];
          lan = [ ];
        };
      };

    testWebAloneEvaluates = {
      expr = (evalAlone [
        self.nixosModules.uptight-web
        { services.uptight-web = { enable = true; webTokenFile = "/run/secrets/web"; }; }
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
