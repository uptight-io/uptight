# services.uptight: the Uptight monitoring server (hub), as the uptight .deb runs
# it (deploy/uptight.service, /etc/uptight/server.yaml).
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.uptight;
  uptightLib = import ./lib.nix { inherit lib; };
  settingsFormat = pkgs.formats.yaml { };

  credentialsDir = "/run/credentials/uptight.service";
  # exported by the start script as the overrides internal/config/server.go reads
  envCredentials = [
    { env = "UPTIGHT_API_TOKEN"; id = "api-token"; file = cfg.apiTokenFile; }
    { env = "UPTIGHT_ENROLLMENT_TOKEN"; id = "enrollment-token"; file = cfg.enrollmentTokenFile; }
    { env = "UPTIGHT_MCP_TOKEN"; id = "mcp-token"; file = cfg.mcpTokenFile; }
    { env = "UPTIGHT_WEB_TOKEN"; id = "web-token"; file = cfg.webTokenFile; }
    { env = "UPTIGHT_AUTH_SECRET_KEY"; id = "auth-secret-key"; file = cfg.authSecretKeyFile; }
    { env = "UPTIGHT_DATABASE_URL"; id = "database-url"; file = cfg.databaseUrlFile; }
    { env = "UPTIGHT_DEADMAN_URL"; id = "deadman-url"; file = cfg.deadmanUrlFile; }
  ];
  # read by the hub itself (finalSettings.secrets_file points at it)
  secretsCredential = { env = null; id = "secrets"; file = cfg.secretsFile; };

  secretFileOption = example: description: lib.mkOption {
    type = lib.types.nullOr lib.types.str;
    default = null;
    inherit example;
    description = ''
      ${description} Absolute path of a file (for example a sops-nix or agenix
      secret), passed with systemd LoadCredential=; it never enters the Nix
      store, so this is a string, not a path.
    '';
  };

  # The config directory the hub loads (config.dir). A copy, not a symlink:
  # the hub walks config.dir without following a symlinked root.
  configDirValue =
    if cfg.configDir == null then
      "${pkgs.runCommand "uptight-starter-config" { } ''
        mkdir $out
        cp ${cfg.package}/share/uptight/starter.yaml $out/uptight.yaml
      ''}"
    else if builtins.isPath cfg.configDir && cfg.validateConfig then
      # a config typo fails nixos-rebuild instead of the running hub; no
      # --strict-secrets: secrets are not available at build time
      "${pkgs.runCommand "uptight-config-validated" { } ''
        cp -r ${cfg.configDir} $out
        ${lib.getExe cfg.package} validate $out
      ''}"
    else "${cfg.configDir}";

  # what is rendered to server.yaml: unset (null) settings are left out, so
  # the hub's own defaults apply; the user's other config keys (e.g. poll)
  # stay next to config.dir
  finalSettings = lib.recursiveUpdate (uptightLib.dropNulls cfg.settings) (
    lib.optionalAttrs (cfg.settings.config.git or null == null) { config.dir = configDirValue; }
    // lib.optionalAttrs (cfg.secretsFile != null) { secrets_file = "${credentialsDir}/secrets"; }
  );

  # tokens written in settings land world-readable in the store
  storeTokens =
    lib.optional ((cfg.settings.mcp.tokens or [ ]) != [ ]) "settings.mcp.tokens"
    ++ lib.optional (lib.any (t: t ? token) (cfg.settings.agents.enrollment_tokens or [ ]))
      "settings.agents.enrollment_tokens"
    ++ lib.optional (lib.any (t: t ? token) (cfg.settings.auth.web_tokens or [ ])) "settings.auth.web_tokens"
    ++ lib.optional ((cfg.settings.auth or { }) ? secret_key) "settings.auth.secret_key";
in
{
  # the module system deduplicates by key: importing nixosModules.default and
  # nixosModules.uptight together does not declare the options twice
  key = "uptight/nix/modules/uptight.nix";
  _file = ./uptight.nix;

  options.services.uptight = {
    enable = lib.mkEnableOption "the Uptight monitoring server";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.uptight;
      defaultText = lib.literalExpression "uptight.packages.\${pkgs.stdenv.hostPlatform.system}.uptight";
      description = "The uptight package (the flake's own build, on Go 1.27).";
    };

    settings = lib.mkOption {
      default = { };
      description = ''
        server.yaml settings (dist/templates/server.example.yaml). Any key the
        hub knows may be set; unset (null) keys are left out, so the hub's own
        default applies. The file is world-readable in the Nix store: deliver
        api_token, database passwords and tokens with the *File options or
        environmentFile instead. config.dir is set through configDir.
      '';
      type = lib.types.submodule {
        freeformType = settingsFormat.type;
        options = {
          listen = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1:8090";
            description = "Address the hub's HTTP API listens on (host:port).";
          };
          ping_privileged = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Use raw ICMP sockets for ping checks (the unit grants
              CAP_NET_RAW), as the .deb's server.example.yaml.
            '';
          };
        };
      };
    };

    configDir = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      example = lib.literalExpression "./uptight-config";
      description = ''
        The checks/channels/alert_rules directory (server.yaml config.dir).
        A Nix path such as ./uptight-config is copied into the store (and
        validated, see validateConfig); a string such as "/etc/uptight/config"
        is used in place and may change at run time. null, with no
        settings.config.git, uses the .deb's starter config (one check on the
        hub's own /healthz). Exactly one of configDir and settings.config.git.
      '';
    };

    validateConfig = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Run `uptight validate` on a configDir given as a Nix path at build time,
        so a config error fails nixos-rebuild instead of the running hub.
        Unresolvable ''${secret:name} references only warn.
      '';
    };

    apiTokenFile = secretFileOption "/run/secrets/uptight-api-token"
      "The admin API token (UPTIGHT_API_TOKEN; server.yaml api_token).";
    enrollmentTokenFile = secretFileOption "/run/secrets/uptight-enrollment-token"
      "One more agent enrollment token, named \"env\" (UPTIGHT_ENROLLMENT_TOKEN).";
    mcpTokenFile = secretFileOption "/run/secrets/uptight-mcp-token"
      "One more MCP token, named \"env\" (UPTIGHT_MCP_TOKEN).";
    webTokenFile = secretFileOption "/run/secrets/uptight-web-token" ''
      uptight-web's relay token, added to auth.web_tokens as a token named
      "env" (UPTIGHT_WEB_TOKEN): at least 32 characters, different from every
      other token. services.uptight-web on the same host sends it instead of
      the API token.'';
    authSecretKeyFile = secretFileOption "/run/secrets/uptight-auth-key" ''
      auth.secret_key (UPTIGHT_AUTH_SECRET_KEY): base64 of 32 random bytes
      (head -c 32 /dev/urandom | base64). It encrypts two-factor secrets, so
      built-in sign-in (settings.auth.mode = "native") needs it. Back it up:
      losing it means resetting everyone's two-factor.'';
    databaseUrlFile = secretFileOption "/run/secrets/uptight-database-url"
      "The PostgreSQL URL, with its password (UPTIGHT_DATABASE_URL).";
    deadmanUrlFile = secretFileOption "/run/secrets/uptight-deadman-url"
      "The dead man's switch URL (UPTIGHT_DEADMAN_URL).";
    secretsFile = secretFileOption "/run/secrets/uptight-secrets.yaml" ''
      The secrets file for ''${secret:name} in the config (server.yaml
      secrets_file, named there as ${credentialsDir}/secrets).
    '';

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/uptight.env";
      description = ''
        Absolute path of an environment file (EnvironmentFile=), for example
        UPTIGHT_SECRET_<NAME>, UPTIGHT_NODE_ID or UPTIGHT_ADVERTISE_URL. Unlike
        the .deb's optional /etc/uptight/env, the file must exist: the unit
        fails and retries until it does.
      '';
    };

    database.createLocally = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Run PostgreSQL on this host (services.postgresql, 16 or newer) with a
        "uptight" database and role, reached over the Unix socket with peer
        authentication (settings.database_url defaults to
        postgres:///uptight?host=/run/postgresql&user=uptight).
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open the port of settings.listen in the firewall. Only useful with a
        non-loopback listen address (the default is 127.0.0.1:8090).
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = settingsFormat.generate "server.yaml" finalSettings;
      defaultText = lib.literalMD "the rendered server.yaml";
      description = "The rendered server.yaml (a store path; it holds no secrets).";
    };

    finalSettings = lib.mkOption {
      type = lib.types.attrs;
      internal = true;
      readOnly = true;
      default = finalSettings;
      description = "The settings rendered to server.yaml.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      uptightLib.absolutePathAssertions "services.uptight" {
        inherit (cfg) apiTokenFile enrollmentTokenFile mcpTokenFile webTokenFile authSecretKeyFile databaseUrlFile
          deadmanUrlFile secretsFile environmentFile;
      }
      ++ [
        {
          assertion = !(cfg.settings ? api_token);
          message = "services.uptight.settings.api_token must not be set: use services.uptight.apiTokenFile (settings are world-readable in the Nix store)";
        }
        {
          assertion = cfg.apiTokenFile != null || cfg.environmentFile != null;
          message = "services.uptight.apiTokenFile must be set (or UPTIGHT_API_TOKEN in services.uptight.environmentFile): the hub refuses to start without an API token";
        }
        {
          # the hub exits 78 without database_url, which Restart= does not retry
          assertion = cfg.database.createLocally || cfg.databaseUrlFile != null
            || (cfg.settings.database_url or null) != null || cfg.environmentFile != null;
          message = "services.uptight needs a database: set database.createLocally, databaseUrlFile, settings.database_url (no password) or UPTIGHT_DATABASE_URL in environmentFile";
        }
        {
          assertion = !(cfg.database.createLocally && cfg.databaseUrlFile != null);
          message = "services.uptight.database.createLocally and services.uptight.databaseUrlFile are mutually exclusive";
        }
        {
          assertion = !(cfg.configDir != null && (cfg.settings.config.git or null) != null);
          message = "services.uptight.configDir and services.uptight.settings.config.git are mutually exclusive (the hub loads exactly one)";
        }
        {
          assertion = !((cfg.settings.config or { }) ? dir);
          message = "services.uptight.settings.config.dir must not be set: use services.uptight.configDir";
        }
        {
          assertion = !cfg.database.createLocally
            || lib.versionAtLeast config.services.postgresql.package.version "16";
          message = "services.uptight.database.createLocally needs PostgreSQL 16 or newer (services.postgresql.package is ${lib.versions.major config.services.postgresql.package.version}.x)";
        }
      ];

    warnings = map
      (key: "services.uptight.${key} holds tokens, which are world-readable in the Nix store: prefer services.uptight.enrollmentTokenFile / mcpTokenFile / webTokenFile or UPTIGHT_* variables in environmentFile")
      storeTokens;

    # pgx over the Unix socket, peer authentication as the uptight user; a
    # user's own settings.database_url wins
    services.uptight.settings.database_url =
      lib.mkIf cfg.database.createLocally (lib.mkDefault "postgres:///uptight?host=/run/postgresql&user=uptight");

    # alert links point at uptight-web (<public_url>/checks/<name>), as the .deb's
    # server.example.yaml; a user's own settings.public_url wins. Works when the
    # uptight-web module is not imported.
    services.uptight.settings.public_url =
      lib.mkIf ((config.services.uptight-web.enable or false) && (config.services.uptight-web.publicUrl or null) != null)
        (lib.mkDefault config.services.uptight-web.publicUrl);

    services.postgresql = lib.mkIf cfg.database.createLocally {
      enable = true;
      ensureDatabases = [ "uptight" ];
      ensureUsers = [ { name = "uptight"; ensureDBOwnership = true; } ];
    };

    # as the .deb: a static user (PostgreSQL peer authentication needs the
    # Unix user uptight, and git+ssh config reads ~/.ssh)
    users.users.uptight = {
      isSystemUser = true;
      group = "uptight";
      home = "/var/lib/uptight";
    };
    users.groups.uptight = { };

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ (uptightLib.listenPort cfg.settings.listen) ];

    # uptight validate / test for operators, as on Ubuntu
    environment.systemPackages = [ cfg.package ];

    systemd.services.uptight = {
      description = "Uptight monitoring server";
      wantedBy = [ "multi-user.target" ];
      # wants, not requires (deb parity: database errors exit 1 and Restart=
      # retries; a requires would leave the hub down after a failed database
      # start). postgresql.target is reached after postgresql-setup has run
      # ensureDatabases/ensureUsers.
      after = [ "network-online.target" ] ++ lib.optional cfg.database.createLocally "postgresql.target";
      wants = [ "network-online.target" ] ++ lib.optional cfg.database.createLocally "postgresql.target";

      # config.git runs git, which uses ssh for git@ URLs
      path = [ pkgs.git pkgs.openssh ];

      serviceConfig = {
        # logs go to the journal only (no -log-file, no LogsDirectory)
        ExecStart = pkgs.writeShellScript "uptight-start" (uptightLib.startScriptText {
          exec = "${lib.getExe cfg.package} server -c ${cfg.configFile}";
          credentials = envCredentials;
        });
        # the start script would otherwise tag the journal uptight-start
        SyslogIdentifier = "uptight";
        LoadCredential = uptightLib.loadCredentials (envCredentials ++ [ secretsCredential ]);
        # no leading "-": the operator named this file, so a missing one is a typo
        # or a secret delivered late; the start fails and Restart= retries
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;

        User = "uptight";
        Group = "uptight";
        # Creates /var/lib/uptight (owned by uptight) for the git config workdir.
        StateDirectory = "uptight";
        Restart = "always";
        RestartSec = 5;
        # Exit 78 (EX_CONFIG) means server.yaml needs editing (the journal names
        # the key): fix the configuration and switch again.
        RestartPreventExitStatus = 78;
        # Raw ICMP sockets for ping checks (settings.ping_privileged).
        AmbientCapabilities = [ "CAP_NET_RAW" ];
      };
    };
  };
}
