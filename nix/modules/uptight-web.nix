# services.uptight-web: the Uptight web UI, as the uptight-web .deb runs it
# (deploy/uptight-web.service, /etc/uptight/web.env). How people sign in
# (auth.mode), their address (public_url) and the sign-in proxy's settings
# (auth.header.*) are the hub's: uptight-web reads them from the hub's
# GET /api/v1/auth/config, so they are set in services.uptight.settings.
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.uptight-web;
  uptightLib = import ./lib.nix { inherit lib; };

  # works when this module is imported alone (no services.uptight option)
  hubEnabled = config.services.uptight.enable or false;
  hubAuth = if hubEnabled then config.services.uptight.settings.auth or { } else { };

  # exported by the start script (web/src/config.js reads UPTIGHT_WEB_TOKEN;
  # the TLS files are passed as the names of their credential copies)
  envCredentials = [
    { env = "UPTIGHT_WEB_TOKEN"; id = "web-token"; file = cfg.webTokenFile; }
    { env = "UPTIGHT_WEB_TLS_CERT"; id = "tls-cert"; file = cfg.tlsCertFile; path = true; }
    { env = "UPTIGHT_WEB_TLS_KEY"; id = "tls-key"; file = cfg.tlsKeyFile; path = true; }
  ];

  # web/src/config.js's variables; unset (null) options are left out
  webEnvironment =
    {
      NODE_ENV = "production";
      UPTIGHT_API_URL = cfg.apiUrl;
      UPTIGHT_WEB_LISTEN = cfg.listen;
      UPTIGHT_WEB_TLS = cfg.tls;
    }
    // lib.optionalAttrs (cfg.statusListen != null) { UPTIGHT_WEB_STATUS_LISTEN = cfg.statusListen; }
    // cfg.extraEnvironment;

  # variables uptight-web no longer reads (the hub's settings decide), set
  # through extraEnvironment
  movedVariables = lib.filter (n: cfg.extraEnvironment ? ${n}) [
    "UPTIGHT_WEB_PUBLIC_URL" "UPTIGHT_WEB_ALLOW_HTTP" "UPTIGHT_WEB_IDENTITY_HEADER" "UPTIGHT_WEB_DEFAULT_USER"
    "UPTIGHT_WEB_GROUPS_HEADER" "UPTIGHT_WEB_PROXY_ADDRS" "UPTIGHT_API_TOKEN"
  ];

  removed = name: instructions:
    lib.mkRemovedOptionModule [ "services" "uptight-web" name ] instructions;
in
{
  # the module system deduplicates by key: importing nixosModules.default and
  # nixosModules.uptight-web together does not declare the options twice
  key = "uptight/nix/modules/uptight-web.nix";
  _file = ./uptight-web.nix;

  imports = [
    (removed "auth" "uptight-web follows the hub's auth.mode: set services.uptight.settings.auth.mode (\"native\", the default, or \"header\").")
    (removed "publicUrl" "uptight-web reads the hub's public_url: set services.uptight.settings.public_url.")
    (removed "allowHttp" "set services.uptight.settings.auth.allow_http on the hub, or better, an https public_url (uptight-web serves https itself).")
    (removed "apiTokenFile" "uptight-web only uses a relay token: set services.uptight-web.webTokenFile (a hub on this host provides one).")
    (removed "identityHeader" "set services.uptight.settings.auth.header.identity_header on the hub.")
    (removed "defaultUser" "set services.uptight.settings.auth.header.default_user on the hub.")
  ];

  options.services.uptight-web = {
    enable = lib.mkEnableOption "the Uptight web UI";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.uptight-web;
      defaultText = lib.literalExpression "uptight.packages.\${pkgs.stdenv.hostPlatform.system}.uptight-web";
      description = "The uptight-web package (the flake's own build, on Node 22).";
    };

    listen = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:8091";
      description = ''
        Address of the UI (UPTIGHT_WEB_LISTEN, host:port). The default is
        for http://localhost:8091 on this host (an SSH tunnel from
        elsewhere). For the machines on your network, listen on 0.0.0.0:8091
        and set the hub's settings.public_url to
        https://<this host's name or address>:8091: with built-in sign-in
        uptight-web then serves https itself (see tls). In header mode keep
        it on loopback behind the sign-in proxy, or set the hub's
        settings.auth.header.proxy_addrs.
      '';
    };

    apiUrl = lib.mkOption {
      type = lib.types.str;
      default =
        if hubEnabled
        then "http://127.0.0.1:${toString (uptightLib.listenPort config.services.uptight.settings.listen)}"
        else "http://127.0.0.1:8090";
      defaultText = lib.literalExpression ''
        if config.services.uptight.enable
        then "http://127.0.0.1:<port of services.uptight.settings.listen>"
        else "http://127.0.0.1:8090"
      '';
      description = ''
        The hub's base URL (UPTIGHT_API_URL). Follows the port of a hub on the
        same host; a hub bound to one specific non-loopback address needs this
        set by hand.
      '';
    };

    webTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = if hubEnabled then config.services.uptight.webTokenFile else null;
      defaultText = lib.literalExpression
        "if config.services.uptight.enable then config.services.uptight.webTokenFile else null";
      example = "/run/secrets/uptight-web-token";
      description = ''
        Absolute path of a file holding uptight-web's relay token
        (UPTIGHT_WEB_TOKEN): one of the hub's auth.web_tokens, at least 32
        characters. uptight-web needs it in every mode and never holds the
        hub's API token. Passed with systemd LoadCredential=; it never
        enters the Nix store, so this is a string, not a path. Defaults to
        the hub's webTokenFile when the hub runs on this host: the relay
        token the hub generates (/var/lib/uptight/web-token).
      '';
    };

    tls = lib.mkOption {
      type = lib.types.enum [ "auto" "on" "off" ];
      default = "auto";
      description = ''
        Built-in https on listen's port (UPTIGHT_WEB_TLS). "auto" serves it
        when the hub signs people in itself (auth.mode native), its
        public_url is https and listen is not loopback; "on" always; "off"
        never (a TLS reverse proxy in front, which sends
        X-Forwarded-Proto: https). Without tlsCertFile, uptight-web makes a
        self-signed certificate, keeps it in its state directory
        (/var/lib/uptight-web) and logs its sha256 fingerprint. Plain http
        on the same port is redirected to public_url.
      '';
    };

    tlsCertFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/acme/uptight.example.com/fullchain.pem";
      description = ''
        Absolute path of a PEM certificate (chain) for built-in https
        (UPTIGHT_WEB_TLS_CERT), with tlsKeyFile; both or neither. Passed
        with systemd LoadCredential=, so files only root can read work, and
        read at start: there is no reload, so a renewal must restart
        uptight-web, as security.acme.certs.<name>.reloadServices =
        [ "uptight-web" ] does.
      '';
    };

    tlsKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/acme/uptight.example.com/key.pem";
      description = "Absolute path of the PEM private key of tlsCertFile (UPTIGHT_WEB_TLS_KEY).";
    };

    statusListen = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "127.0.0.1:8092";
      description = ''
        Address of the public status page listener (UPTIGHT_WEB_STATUS_LISTEN,
        host:port); off when null. Must differ from listen.
      '';
    };

    extraEnvironment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = { UPTIGHT_WEB_TRUST_PROXY = "loopback"; };
      description = ''
        More environment variables, merged last. They are world-readable in
        the Nix store: put secrets in environmentFile.
      '';
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/uptight-web.env";
      description = ''
        Absolute path of an environment file (EnvironmentFile=), the
        counterpart of the .deb's /etc/uptight/web.env. The file must exist: the
        unit fails and retries until it does.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open the ports of listen and statusListen in the firewall. Only
        useful with non-loopback addresses (the defaults are loopback).
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      uptightLib.absolutePathAssertions "services.uptight-web" {
        inherit (cfg) webTokenFile tlsCertFile tlsKeyFile environmentFile;
      }
      ++ [
        {
          assertion = cfg.webTokenFile != null || cfg.environmentFile != null;
          message = "services.uptight-web.webTokenFile must be set (or UPTIGHT_WEB_TOKEN in services.uptight-web.environmentFile): uptight-web needs one of the hub's relay tokens (auth.web_tokens); a hub on this host provides one";
        }
        {
          assertion = (cfg.tlsCertFile == null) == (cfg.tlsKeyFile == null);
          message = "services.uptight-web.tlsCertFile and services.uptight-web.tlsKeyFile must be set together";
        }
        {
          assertion = cfg.tls != "off" || cfg.tlsCertFile == null;
          message = "services.uptight-web.tls is \"off\", so services.uptight-web.tlsCertFile and tlsKeyFile would not be used (uptight-web refuses to start): remove them, or set tls to \"auto\" or \"on\"";
        }
        {
          assertion = cfg.statusListen == null || cfg.statusListen != cfg.listen;
          message = "services.uptight-web.statusListen must differ from services.uptight-web.listen";
        }
        {
          assertion = movedVariables == [ ];
          message = "services.uptight-web.extraEnvironment sets ${lib.concatStringsSep ", " movedVariables}, which uptight-web no longer reads: auth.mode, public_url, auth.allow_http and auth.header.* (identity_header, default_user, groups_header, proxy_addrs) are the hub's settings (services.uptight.settings), and uptight-web only uses its relay token (webTokenFile)";
        }
        {
          assertion = !(cfg.extraEnvironment ? UPTIGHT_WEB_TOKEN);
          message = "services.uptight-web.extraEnvironment.UPTIGHT_WEB_TOKEN must not be set: use services.uptight-web.webTokenFile (extraEnvironment is world-readable in the Nix store)";
        }
      ];

    # Header mode only (native mode signs people in itself), and only when the
    # hub on this host says so; a hub elsewhere is not known here.
    warnings = lib.optional
      ((hubAuth.mode or null) == "header" && (hubAuth.header.proxy_addrs or [ ]) == [ ]
        && !uptightLib.isLoopback cfg.listen)
      "services.uptight-web.listen (${cfg.listen}) is not loopback while the hub's settings.auth.mode is \"header\": uptight-web has no sign-in of its own and trusts the identity header, so anyone who can reach it can act as any user. Keep it on 127.0.0.1 behind the sign-in proxy, or set services.uptight.settings.auth.header.proxy_addrs to the proxy's address; only statusListen is meant to be public.";

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall (
      [ (uptightLib.listenPort cfg.listen) ]
      ++ lib.optional (cfg.statusListen != null) (uptightLib.listenPort cfg.statusListen)
    );

    systemd.services.uptight-web = {
      description = "Uptight web UI";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optional hubEnabled "uptight.service";
      wants = [ "network-online.target" ];

      environment = webEnvironment;

      serviceConfig = {
        # logs go to the journal only (no UPTIGHT_WEB_LOG_FILE, no LogsDirectory)
        ExecStart = pkgs.writeShellScript "uptight-web-start" (uptightLib.startScriptText {
          exec = lib.getExe cfg.package;
          credentials = envCredentials;
        });
        # the start script would otherwise tag the journal uptight-web-start
        SyslogIdentifier = "uptight-web";
        LoadCredential = uptightLib.loadCredentials envCredentials;
        # no leading "-": the operator named this file, so a missing one is a typo
        # or a secret delivered late; the start fails and Restart= retries
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;
        UnsetEnvironment = [ "NEW_RELIC_LICENSE" "SFL_USE_SYSLOG" ];

        DynamicUser = true;
        # the self-signed certificate of built-in https; uptight-web finds it
        # through $STATE_DIRECTORY
        StateDirectory = "uptight-web";
        StateDirectoryMode = "0700";
        # No ExecReload: LoadCredential= copies tlsCertFile and tlsKeyFile at
        # start, so a SIGHUP would re-read the old copies. Without it, a
        # reload (security.acme's reloadServices) restarts the unit.
        Restart = "always";
        RestartSec = 5;
        # Exit 78 (EX_CONFIG) means the environment needs editing (the journal
        # names the variable): fix the configuration and switch again.
        RestartPreventExitStatus = 78;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
      };
    };
  };
}
