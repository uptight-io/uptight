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

  # the hub base: every testHub* case adds to it (two modules, so nested options merge)
  hubBase = { enable = true; apiTokenFile = "/run/secrets/api"; };
  hub = extra: evalWith [ { services.uptight = hubBase; } { services.uptight = extra; } ];
  hubFinal = extra: (hub extra).services.uptight.finalSettings;
  hubUnit = config: config.systemd.services.uptight;
  fixtureConfigDir = ./fixtures/uptight-config;

  # the web base: every testWeb* case adds to it
  webBase = { enable = true; apiTokenFile = "/run/secrets/api"; };
  web = extra: evalWith [ { services.uptight-web = webBase; } { services.uptight-web = extra; } ];
  webUnit = config: config.systemd.services.uptight-web;

  credList = [
    { env = "A"; id = "a"; file = "/s/a"; }
    { env = "B"; id = "b"; file = null; }
  ];
  script = uptightLib.startScriptText { exec = "/bin/x run"; credentials = credList; };
  scriptLines = lib.filter (l: l != "") (lib.splitString "\n" script);

  tests = {
    testStartScriptText = {
      expr = {
        exportsA = lib.hasInfix ''export A="$(< "$CREDENTIALS_DIRECTORY/a")"'' script;
        noB = !(lib.hasInfix "B=" script);
        lastLine = lib.last scriptLines;
        loadCredentials = uptightLib.loadCredentials credList;
        ports = [ (uptightLib.listenPort "127.0.0.1:8091") (uptightLib.listenPort "[::]:8092") ];
        loopback = map uptightLib.isLoopback
          [ "127.0.0.1:8091" "localhost:1" "[::1]:2" "0.0.0.0:8091" "[::]:8092" "10.0.0.5:8091" ];
      };
      expected = {
        exportsA = true;
        noB = true;
        lastLine = "exec /bin/x run";
        loadCredentials = [ "a:/s/a" ];
        ports = [ 8091 8092 ];
        loopback = [ true true true false false false ];
      };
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
          noToken = count (evalWith [ { services.uptight = { enable = true; databaseUrlFile = "/run/secrets/db"; }; } ]);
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
        noWebUrl = (hubFinal { }) ? public_url;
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
        webDisabled = false;
        hubAlone = false;
      };
    };

    testHubFirewall = {
      expr = lib.elem 9000 (hub { openFirewall = true; settings.listen = "0.0.0.0:9000"; })
        .networking.firewall.allowedTCPPorts;
      expected = true;
    };

    testWebEnvironment =
      let env = (webUnit (web { })).environment;
      in {
        expr = {
          set = lib.getAttrs [ "NODE_ENV" "UPTIGHT_API_URL" "UPTIGHT_WEB_LISTEN" "UPTIGHT_WEB_IDENTITY_HEADER" ] env;
          unset = lib.filter (n: env ? ${n}) [
            "UPTIGHT_WEB_PUBLIC_URL" "UPTIGHT_WEB_STATUS_LISTEN" "UPTIGHT_WEB_DEFAULT_USER" "UPTIGHT_API_TOKEN"
          ];
          optional = lib.getAttrs [ "UPTIGHT_WEB_PUBLIC_URL" "UPTIGHT_WEB_STATUS_LISTEN" "UPTIGHT_WEB_DEFAULT_USER" "EXTRA" ]
            (webUnit (web {
              publicUrl = "https://uptight.example";
              statusListen = "127.0.0.1:8092";
              defaultUser = "ops";
              extraEnvironment.EXTRA = "1";
            })).environment;
        };
        expected = {
          set = {
            NODE_ENV = "production";
            UPTIGHT_API_URL = "http://127.0.0.1:8090";
            UPTIGHT_WEB_LISTEN = "127.0.0.1:8091";
            UPTIGHT_WEB_IDENTITY_HEADER = "X-Forwarded-User";
          };
          unset = [ ];
          optional = {
            UPTIGHT_WEB_PUBLIC_URL = "https://uptight.example";
            UPTIGHT_WEB_STATUS_LISTEN = "127.0.0.1:8092";
            UPTIGHT_WEB_DEFAULT_USER = "ops";
            EXTRA = "1";
          };
        };
      };

    testWebTokenDefaultsToHub =
      let
        unit = webUnit (evalWith [ { services.uptight = hubBase; services.uptight-web.enable = true; } ]);
      in
      {
        expr = {
          loadCredential = unit.serviceConfig.LoadCredential;
          afterHub = lib.elem "uptight.service" unit.after;
          script = lib.hasInfix "uptight-web-start" (toString unit.serviceConfig.ExecStart);
        };
        expected = {
          loadCredential = [ "api-token:/run/secrets/api" ];
          afterHub = true;
          script = true;
        };
      };

    # with a relay token on the hub, uptight-web on the same host sends it and
    # never gets the hub's API token
    testWebRelayTokenDefaultsToHub =
      let
        config = evalWith [
          { services.uptight = hubBase // { webTokenFile = "/run/secrets/web"; }; services.uptight-web.enable = true; }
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

    testWebFirewall =
      let
        config = web { listen = "0.0.0.0:8091"; statusListen = "0.0.0.0:8092"; openFirewall = true; };
        warnings = uptightWarnings "services.uptight-web" config;
      in
      {
        expr = {
          ports = lib.all (p: lib.elem p config.networking.firewall.allowedTCPPorts) [ 8091 8092 ];
          count = builtins.length warnings;
          notLoopback = lib.all (lib.hasPrefix "services.uptight-web.listen (0.0.0.0:8091) is not loopback") warnings;
        };
        expected = { ports = true; count = 1; notLoopback = true; };
      };

    testWebAssertions =
      let
        noToken = failedAssertions (evalWith [ { services.uptight-web.enable = true; } ]);
        sameListen = failedAssertions (web { statusListen = "127.0.0.1:8091"; });
        tokenInEnv = failedAssertions (web { extraEnvironment.UPTIGHT_API_TOKEN = "x"; });
        relayInEnv = failedAssertions (web { extraEnvironment.UPTIGHT_WEB_TOKEN = "x"; });
        relativeRelay = failedAssertions (web { webTokenFile = "web-token"; });
      in
      {
        expr = {
          noToken = builtins.length noToken;
          sameListen = builtins.length sameListen;
          mustDiffer = lib.all (lib.hasInfix "must differ") sameListen;
          tokenInEnv = builtins.length tokenInEnv;
          relayInEnv = builtins.length relayInEnv;
          relativeRelay = builtins.length relativeRelay;
        };
        expected = { noToken = 1; sameListen = 1; mustDiffer = true; tokenInEnv = 1; relayInEnv = 1; relativeRelay = 1; };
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
in
# failure values hold store paths of x86_64-linux derivations (configFile, ExecStart);
# keeping their context would make the darwin check depend on Linux builds
# ("required system x86_64-linux") instead of printing the failure list
pkgs.runCommand "uptight-module-eval"
{
  failuresJson = builtins.unsafeDiscardStringContext (builtins.toJSON failures);
  passAsFile = [ "failuresJson" ];
}
  (if failures == [ ] then ''
    echo "${toString n} tests passed" > $out
  '' else ''
    echo "uptight module-eval: ${toString (builtins.length failures)} of ${toString n} tests failed:" >&2
    cat "$failuresJsonPath" >&2
    echo >&2
    exit 1
  '')
