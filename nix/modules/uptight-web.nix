# services.uptight-web: the Uptight web UI, as the uptight-web .deb runs it
# (deploy/uptight-web.service, /etc/uptight/web.env).
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.uptight-web;
  uptightLib = import ./lib.nix { inherit lib; };

  # works when this module is imported alone (no services.uptight option)
  hubEnabled = config.services.uptight.enable or false;

  # exported by the start script (web/src/config.js reads UPTIGHT_API_TOKEN)
  envCredentials = [
    { env = "UPTIGHT_API_TOKEN"; id = "api-token"; file = cfg.apiTokenFile; }
  ];

  # web/src/config.js's variables; unset (null) options are left out
  webEnvironment =
    {
      NODE_ENV = "production";
      UPTIGHT_API_URL = cfg.apiUrl;
      UPTIGHT_WEB_LISTEN = cfg.listen;
      UPTIGHT_WEB_IDENTITY_HEADER = cfg.identityHeader;
    }
    // lib.optionalAttrs (cfg.publicUrl != null) { UPTIGHT_WEB_PUBLIC_URL = cfg.publicUrl; }
    // lib.optionalAttrs (cfg.defaultUser != null) { UPTIGHT_WEB_DEFAULT_USER = cfg.defaultUser; }
    // lib.optionalAttrs (cfg.statusListen != null) { UPTIGHT_WEB_STATUS_LISTEN = cfg.statusListen; }
    // cfg.extraEnvironment;
in
{
  # the module system deduplicates by key: importing nixosModules.default and
  # nixosModules.uptight-web together does not declare the options twice
  key = "uptight/nix/modules/uptight-web.nix";
  _file = ./uptight-web.nix;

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
        Address of the UI (UPTIGHT_WEB_LISTEN, host:port). uptight-web has no
        authentication of its own: keep it on loopback behind the SSO proxy
        that sets identityHeader.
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

    apiTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = if hubEnabled then config.services.uptight.apiTokenFile else null;
      defaultText = lib.literalExpression
        "if config.services.uptight.enable then config.services.uptight.apiTokenFile else null";
      example = "/run/secrets/uptight-api-token";
      description = ''
        Absolute path of a file holding the hub's API token (UPTIGHT_API_TOKEN),
        for example a sops-nix or agenix secret. Passed with systemd
        LoadCredential=; it never enters the Nix store, so this is a string,
        not a path. Defaults to the hub's token file when the hub runs on this
        host (the .deb's postinst does the same).
      '';
    };

    publicUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "https://uptight.example.com";
      description = "uptight-web's browser-facing URL behind the SSO console (UPTIGHT_WEB_PUBLIC_URL); enables the Origin check on POSTs.";
    };

    identityHeader = lib.mkOption {
      type = lib.types.str;
      default = "X-Forwarded-User";
      description = "Request header naming the signed-in user, set by the SSO proxy (UPTIGHT_WEB_IDENTITY_HEADER).";
    };

    defaultUser = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        The actor recorded for a request without identityHeader
        (UPTIGHT_WEB_DEFAULT_USER). uptight-web's default: "web".
      '';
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
      example = { NEW_RELIC_APP_NAME = "uptight-web"; };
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
        inherit (cfg) apiTokenFile environmentFile;
      }
      ++ [
        {
          assertion = cfg.apiTokenFile != null || cfg.environmentFile != null;
          message = "services.uptight-web.apiTokenFile must be set (or UPTIGHT_API_TOKEN in services.uptight-web.environmentFile): uptight-web refuses to start without the hub's API token";
        }
        {
          assertion = cfg.statusListen == null || cfg.statusListen != cfg.listen;
          message = "services.uptight-web.statusListen must differ from services.uptight-web.listen";
        }
        {
          assertion = !(cfg.extraEnvironment ? UPTIGHT_API_TOKEN);
          message = "services.uptight-web.extraEnvironment.UPTIGHT_API_TOKEN must not be set: use services.uptight-web.apiTokenFile (extraEnvironment is world-readable in the Nix store)";
        }
      ];

    warnings = lib.optional (!uptightLib.isLoopback cfg.listen)
      "services.uptight-web.listen (${cfg.listen}) is not loopback: uptight-web has no authentication of its own and trusts ${cfg.identityHeader}; anyone who can reach it acts as any user with the hub's API token. Keep it on 127.0.0.1 behind the SSO console; only statusListen is meant to be public.";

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

        # no state and no files of its own (the .deb's static user only owns
        # web.env, which environment + LoadCredential replace)
        DynamicUser = true;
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
