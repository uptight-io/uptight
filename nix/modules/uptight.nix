# services.uptight: the Uptight monitoring server (hub), as the uptight .deb runs
# it (deploy/uptight.service, /etc/uptight/server.yaml).
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.uptight;
  uptightLib = import ./lib.nix { inherit lib; };
  settingsFormat = pkgs.formats.yaml { };

  credentialsDir = "/run/credentials/uptight.service";

  # works when the uptight-web module is not imported
  webOnHost = config.services.uptight-web.enable or false;

  # built-in sign-in (settings.auth.mode, defaulted to native below)
  native = (cfg.settings.auth.mode or null) == "native";

  # Secrets the module generates when native mode has no file for them (the
  # defaults of apiTokenFile, authSecretKeyFile and webTokenFile), so a
  # native hub needs no secret manager. They live in the hub's state
  # directory, owned by uptight, 0600; uptight-keygen.service creates them
  # before the hub and uptight-web start and never replaces them.
  generatedApiTokenFile = "/var/lib/uptight/api-token";
  generatedKeyFile = "/var/lib/uptight/auth-secret-key";
  generatedWebTokenFile = "/var/lib/uptight/web-token";
  # 64 hex characters, as the .deb's postinst makes tokens
  hexToken = "od -An -N32 -tx1 /dev/urandom | tr -d ' \\n'";
  generated =
    lib.optional (cfg.apiTokenFile == generatedApiTokenFile)
      { path = generatedApiTokenFile; command = hexToken; }
    # base64 of 32 bytes, as `head -c 32 /dev/urandom | base64` in the docs
    ++ lib.optional (cfg.authSecretKeyFile == generatedKeyFile)
      { path = generatedKeyFile; command = "head -c 32 /dev/urandom | base64"; }
    ++ lib.optional (cfg.webTokenFile == generatedWebTokenFile)
      { path = generatedWebTokenFile; command = hexToken; };
  # the units whose LoadCredential= reads the generated files
  keygenBefore = [ "uptight.service" ] ++ lib.optional webOnHost "uptight-web.service";

  # UPTIGHT_WEB_ALLOW_HTTP: central checks public_url like uptight-web does
  hubEnvironment = lib.optionalAttrs cfg.allowHttp {
    UPTIGHT_WEB_ALLOW_HTTP = "1";
  };

  publicUrl = cfg.settings.public_url or null;

  # exported by the start script as the overrides internal/config/server.go reads
  envCredentials = [
    # a generated API token yields to UPTIGHT_API_TOKEN in environmentFile
    {
      env = "UPTIGHT_API_TOKEN";
      id = "api-token";
      file = cfg.apiTokenFile;
      ifUnset = cfg.apiTokenFile == generatedApiTokenFile;
    }
    { env = "UPTIGHT_ENROLLMENT_TOKEN"; id = "enrollment-token"; file = cfg.enrollmentTokenFile; }
    { env = "UPTIGHT_MCP_TOKEN"; id = "mcp-token"; file = cfg.mcpTokenFile; }
    # a generated relay token is not ifUnset: uptight-web on this host reads
    # the same file, so the hub must send nothing else
    { env = "UPTIGHT_WEB_TOKEN"; id = "web-token"; file = cfg.webTokenFile; }
    # a generated key yields to UPTIGHT_AUTH_SECRET_KEY in environmentFile
    {
      env = "UPTIGHT_AUTH_SECRET_KEY";
      id = "auth-secret-key";
      file = cfg.authSecretKeyFile;
      ifUnset = cfg.authSecretKeyFile == generatedKeyFile;
    }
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

  # `sudo uptight-hub users setup-link --admin you`: the users, tokens and
  # auth commands with the hub's server.yaml, environment and secrets, run as
  # uptight (PostgreSQL peer authentication needs that user with
  # database.createLocally). Root reads the secret files, as systemd does for
  # the unit; setpriv then drops to uptight without a login environment.
  # ${secret:name} references in the auth block resolve only from
  # UPTIGHT_SECRET_* in environmentFile: secretsFile is the unit's credential.
  hubCli = pkgs.writeShellScriptBin "uptight-hub" (
    ''
      if [ "$EUID" -ne 0 ]; then
        echo "uptight-hub reads the hub's secrets: run it with sudo" >&2
        exit 1
      fi
    ''
    # in the unit's order; environmentFile is read as systemd reads
    # EnvironmentFile= (literal values, UPTIGHT_* only), never sourced: this
    # runs as root
    + uptightLib.hubEnvText {
      environment = hubEnvironment;
      inherit (cfg) environmentFile;
      credentials = envCredentials;
    }
    + ''
      exec ${pkgs.util-linux}/bin/setpriv --reuid=uptight --regid=uptight --init-groups -- ${lib.getExe cfg.package} "$@" -c ${cfg.configFile}
    ''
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
        auth.mode defaults to "native" (built-in sign-in), or to
        services.uptight-web.auth when uptight-web runs on this host; native
        mode needs public_url, which follows uptight-web's publicUrl there.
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

    apiTokenFile = (secretFileOption "/run/secrets/uptight-api-token" ''
      The API token (UPTIGHT_API_TOKEN; server.yaml api_token), which the hub
      requires. In header mode it opens the whole API as admin; in native
      mode only with settings.auth.api_token_access = "admin", and it stays
      the secret hubs of one cluster share. In native mode it defaults to
      ${generatedApiTokenFile}, which uptight-keygen.service generates once
      (UPTIGHT_API_TOKEN in environmentFile takes precedence); hubs of one
      cluster need the same token: name a shared file.'') // {
      default = if native then generatedApiTokenFile else null;
      defaultText = lib.literalMD
        "`\"${generatedApiTokenFile}\"` (generated) when `settings.auth.mode` is `\"native\"`, else `null`";
    };
    enrollmentTokenFile = secretFileOption "/run/secrets/uptight-enrollment-token"
      "One more agent enrollment token, named \"env\" (UPTIGHT_ENROLLMENT_TOKEN).";
    mcpTokenFile = secretFileOption "/run/secrets/uptight-mcp-token"
      "One more MCP token, named \"env\" (UPTIGHT_MCP_TOKEN).";
    webTokenFile = (secretFileOption "/run/secrets/uptight-web-token" ''
      uptight-web's relay token, added to auth.web_tokens as a token named
      "env" (UPTIGHT_WEB_TOKEN): at least 32 characters, different from every
      other token. services.uptight-web on the same host sends it instead of
      the API token. In native mode with no settings.auth.web_tokens it
      defaults to ${generatedWebTokenFile}, which uptight-keygen.service
      generates once; a web host elsewhere needs a copy of it.'') // {
      default = if native && (cfg.settings.auth.web_tokens or [ ]) == [ ] then generatedWebTokenFile else null;
      defaultText = lib.literalMD
        "`\"${generatedWebTokenFile}\"` (generated) when `settings.auth.mode` is `\"native\"` and `settings.auth.web_tokens` is empty, else `null`";
    };
    authSecretKeyFile = (secretFileOption "/run/secrets/uptight-auth-key" ''
      auth.secret_key (UPTIGHT_AUTH_SECRET_KEY): base64 of 32 random bytes
      (head -c 32 /dev/urandom | base64). It encrypts two-factor secrets, so
      built-in sign-in (settings.auth.mode = "native") needs it. In native
      mode with no settings.auth.secret_key it defaults to
      ${generatedKeyFile}, which uptight-keygen.service generates once
      (0600, user uptight); UPTIGHT_AUTH_SECRET_KEY in environmentFile takes
      precedence over that file. Back the key up with the database: losing it
      means resetting everyone's two-factor. Hubs of one cluster need the
      same key: name a shared file.'') // {
      default = if native && !((cfg.settings.auth or { }) ? secret_key) then generatedKeyFile else null;
      defaultText = lib.literalMD
        "`\"${generatedKeyFile}\"` (generated) when `settings.auth.mode` is `\"native\"` and `settings.auth.secret_key` is unset, else `null`";
    };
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

    allowHttp = lib.mkOption {
      type = lib.types.bool;
      default = webOnHost && (config.services.uptight-web.allowHttp or false);
      defaultText = lib.literalExpression
        "config.services.uptight-web.enable && config.services.uptight-web.allowHttp";
      description = ''
        Allow built-in sign-in links over plain http on a non-loopback
        settings.public_url, such as http://192.168.1.10:8091 on a home
        network (UPTIGHT_WEB_ALLOW_HTTP=1 for the hub, which checks public_url
        as uptight-web does). Follows services.uptight-web.allowHttp when
        uptight-web runs on this host. Passwords and session cookies then
        cross the network unencrypted: prefer https.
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
          assertion = !native || (cfg.settings.public_url or null) != null;
          message = "services.uptight.settings.public_url must be set in native mode (settings.auth.mode = \"native\", the default): uptight-web's address in the browser, such as https://uptight.example.com. It follows services.uptight-web.publicUrl when uptight-web runs on this host";
        }
        {
          # the hub exits 78 on such a public_url without UPTIGHT_WEB_ALLOW_HTTP=1,
          # which environmentFile may set
          assertion = !native || cfg.allowHttp || cfg.environmentFile != null
            || !builtins.isString publicUrl || !uptightLib.plainHttpOffHost publicUrl;
          message = "services.uptight.settings.public_url (${toString publicUrl}) is plain http on a host other than localhost: built-in sign-in needs https, because session cookies are only safe over https. On a trusted home network set services.uptight.allowHttp = true (it follows services.uptight-web.allowHttp when uptight-web runs on this host)";
        }
        {
          assertion = !native || cfg.authSecretKeyFile != null || ((cfg.settings.auth or { }) ? secret_key) || cfg.environmentFile != null;
          message = "services.uptight.authSecretKeyFile must be set in native mode (or settings.auth.secret_key, or UPTIGHT_AUTH_SECRET_KEY in environmentFile); its default generates one";
        }
        {
          assertion = !native || cfg.webTokenFile != null || (cfg.settings.auth.web_tokens or [ ]) != [ ] || cfg.environmentFile != null;
          message = "services.uptight.webTokenFile must be set in native mode (or settings.auth.web_tokens, or UPTIGHT_WEB_TOKEN in environmentFile): uptight-web needs a relay token; its default generates one";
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

    # Built-in sign-in is the default. With uptight-web on this host the hub
    # follows its auth option, so services.uptight-web.auth = "header" switches
    # both; a user's own settings.auth.mode wins.
    services.uptight.settings.auth.mode = lib.mkDefault
      (if webOnHost then config.services.uptight-web.auth else "native");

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

    # uptight validate / test for operators, as on Ubuntu, and uptight-hub
    # for the commands that need the hub's secrets (the first admin)
    environment.systemPackages = [ cfg.package hubCli ];

    # Generates the native-mode secrets that have no file of their own
    # (authSecretKeyFile, webTokenFile at their defaults). A separate oneshot,
    # not the start script: systemd reads LoadCredential= files before a
    # unit's first process runs, and uptight-web reads the relay token too.
    systemd.services.uptight-keygen = lib.mkIf (generated != [ ]) {
      description = "Uptight sign-in key and relay token";
      before = keygenBefore;
      requiredBy = keygenBefore;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "uptight";
        Group = "uptight";
        StateDirectory = "uptight";
        UMask = "0077";
      };
      script = uptightLib.keygenScriptText generated;
    };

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

      environment = hubEnvironment;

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
