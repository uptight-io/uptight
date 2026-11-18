# services.uptight-agent: the Uptight monitoring agent, as the uptight-agent .deb
# runs it (deploy/uptight-agent.service, /etc/uptight/agent.yaml).
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.uptight-agent;
  uptightLib = import ./lib.nix { inherit lib; };
  settingsFormat = pkgs.formats.yaml { };

  credentialsDir = "/run/credentials/uptight-agent.service";
  # exported by the start script
  envCredentials = [
    { env = "UPTIGHT_ENROLLMENT_TOKEN"; id = "enrollment-token"; file = cfg.enrollmentTokenFile; }
  ];
  # read by the agent itself (finalSettings.secrets_file points at it)
  secretsCredential = { env = null; id = "secrets"; file = cfg.secretsFile; };

  nullOrOption = type: description: lib.mkOption {
    type = lib.types.nullOr type;
    default = null;
    inherit description;
  };

  # what is rendered to /etc/uptight/agent.yaml: unset (null) settings, an empty
  # tags and an empty probes are left out, so the agent's own defaults apply
  finalSettings =
    lib.filterAttrs (n: v: !(lib.elem n [ "tags" "probes" ] && v == { })) (uptightLib.dropNulls cfg.settings)
    // { central_url = cfg.centralUrl; }
    // lib.optionalAttrs (cfg.secretsFile != null) { secrets_file = "${credentialsDir}/secrets"; };
in
{
  # the module system deduplicates by key: importing nixosModules.default and
  # nixosModules.uptight-agent together does not declare the options twice
  key = "uptight/nix/modules/uptight-agent.nix";
  _file = ./uptight-agent.nix;

  options.services.uptight-agent = {
    enable = lib.mkEnableOption "the Uptight monitoring agent";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.uptight-agent;
      defaultText = lib.literalExpression "uptight.packages.\${pkgs.stdenv.hostPlatform.system}.uptight-agent";
      description = "The uptight-agent package (the flake's own build, on Go 1.27).";
    };

    centralUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://uptight.example.com";
      example = "http://uptight.qa.example.com";
      description = ''
        Central's base URL (agent.yaml central_url). Production by default, like
        the .deb. Must be https:// unless settings.allow_insecure_http is true.
      '';
    };

    enrollmentTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/uptight-enrollment-token";
      description = ''
        Absolute path of a file holding an enrollment token from central's
        server.yaml agents.enrollment_tokens (for example a sops-nix or agenix
        secret). It is passed with systemd LoadCredential= as
        UPTIGHT_ENROLLMENT_TOKEN and never enters the Nix store, so this is a
        string, not a path. The token is needed only until the agent has its
        key (/var/lib/uptight-agent/agent.key); without either, the agent exits
        78 and stays stopped.
      '';
    };

    secretsFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/uptight-agent-secrets.yaml";
      description = ''
        Absolute path of the local secrets file for ''${secret:name} in
        assigned checks (agent.yaml secrets_file). Passed with LoadCredential=
        and named in agent.yaml as ${credentialsDir}/secrets, so it never
        enters the Nix store.
      '';
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/uptight-agent.env";
      description = ''
        Absolute path of an environment file (EnvironmentFile=), for example
        UPTIGHT_SECRET_<NAME> variables. Unlike the .deb's optional
        /etc/uptight/agent.env, the file must exist: the unit fails and retries
        until it does.
      '';
    };

    settings = lib.mkOption {
      default = { };
      description = ''
        agent.yaml settings (rendered to /etc/uptight/agent.yaml, root 0600).
        Any key the agent knows may be set; unset (null) keys are left out, so
        the agent's own default applies. central_url, enrollment_token and
        secrets_file are set through centralUrl, enrollmentTokenFile and
        secretsFile instead.
      '';
      type = lib.types.submodule {
        freeformType = settingsFormat.type;
        options = {
          tags = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = { };
            example = { role = "web"; team = "payments"; };
            description = ''
              Static tags. They override AWS tags and central tag_rules. "host"
              and "agent" are reserved.
            '';
          };
          probes = lib.mkOption {
            default = { };
            description = "Limits on the tcp and http probes central assigns to this agent.";
            type = lib.types.submodule {
              freeformType = settingsFormat.type;
              options = {
                allow_hosts = nullOrOption (lib.types.listOf lib.types.str) ''
                  Host globs a probe may connect to. Agent default: any host
                  except link-local.
                '';
                secret_hosts = nullOrOption (lib.types.listOf lib.types.str) ''
                  Host globs, besides loopback, a probe may send a
                  ''${secret:name} value to. Agent default: none.
                '';
                allow_loopback = nullOrOption lib.types.bool ''
                  Let outside checks run from this agent (run_from) reach
                  loopback and this host's own addresses. Agent default: false.
                '';
                allow_link_local = nullOrOption lib.types.bool ''
                  Allow 169.254.0.0/16, fe80::/10 and fd00:ec2::254 (cloud
                  metadata). Agent default: false.
                '';
              };
            };
          };
          discovery_interval = nullOrOption lib.types.str ''
            Full discovery interval (Go duration). Agent default: 60s.
          '';
          observe_interval = nullOrOption lib.types.str ''
            Process and pm2 refresh interval (Go duration). Agent default: 10s.
          '';
          long_running = nullOrOption lib.types.str ''
            How long a Java or Node process must run before it enters the
            inventory (Go duration). Agent default: 5m.
          '';
          aws_metadata = nullOrOption lib.types.bool ''
            Read EC2 instance metadata (IMDSv2). Agent default: true.
          '';
          allow_insecure_http = nullOrOption lib.types.bool ''
            Allow an http:// centralUrl. For tests and labs only. Agent
            default: false.
          '';
          ca_file = nullOrOption lib.types.path ''
            Extra CA certificate(s), PEM, trusted for central in addition to
            the system roots. Not secret: a path literal is copied into the
            store. Agent default: none.
          '';
          state_dir = nullOrOption lib.types.str ''
            State directory (agent.key, assignment.json, buffer/). Agent
            default: /var/lib/uptight-agent (the unit's StateDirectory).
          '';
        };
      };
    };

    configFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = settingsFormat.generate "agent.yaml" finalSettings;
      defaultText = lib.literalMD "the rendered agent.yaml";
      description = "The rendered agent.yaml, installed as /etc/uptight/agent.yaml.";
    };

    finalSettings = lib.mkOption {
      type = lib.types.attrs;
      internal = true;
      readOnly = true;
      default = finalSettings;
      description = "The settings rendered to agent.yaml.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      uptightLib.absolutePathAssertions "services.uptight-agent" {
        inherit (cfg) enrollmentTokenFile secretsFile environmentFile;
      }
      ++ [
        {
          assertion = !(cfg.settings ? enrollment_token);
          message = "services.uptight-agent.settings.enrollment_token must not be set: use services.uptight-agent.enrollmentTokenFile (settings are world-readable in the Nix store)";
        }
        {
          assertion = !(cfg.settings ? central_url);
          message = "services.uptight-agent.settings.central_url must not be set: use services.uptight-agent.centralUrl";
        }
        {
          assertion = !(cfg.settings ? secrets_file);
          message = "services.uptight-agent.settings.secrets_file must not be set: use services.uptight-agent.secretsFile (it is delivered as a credential)";
        }
        {
          assertion = lib.hasPrefix "https://" (lib.toLower cfg.centralUrl) || cfg.settings.allow_insecure_http == true;
          message = "services.uptight-agent.centralUrl must use https (set services.uptight-agent.settings.allow_insecure_http = true to override)";
        }
        {
          assertion = !(lib.any (k: lib.elem (lib.toLower k) [ "host" "agent" ]) (lib.attrNames cfg.settings.tags));
          message = ''services.uptight-agent.settings.tags: "host" and "agent" are reserved'';
        }
      ];

    # The .deb's path and mode. A copied, root-owned file (not a symlink into the
    # store): the agent refuses an agent.yaml that is not root-owned or is group-
    # or world-writable, and `sudo uptight-agent test` finds it with no -c.
    environment.etc."uptight/agent.yaml" = {
      source = cfg.configFile;
      mode = "0600";
    };

    # uptight-agent test / version for operators, as on Ubuntu
    environment.systemPackages = [ cfg.package ];

    systemd.services.uptight-agent = {
      description = "Uptight monitoring agent";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optional (config.services.uptight.enable or false) "uptight.service";
      wants = [ "network-online.target" ];
      restartTriggers = [ cfg.configFile ];

      # pm2 from environment.systemPackages is found as on Ubuntu (/usr/bin): the
      # agent looks for pm2 next to the daemon's node, then on its own PATH. It
      # runs no other command, and FindPM2Daemons/rootPM2Unsafe still vet the binary.
      path = [ "/run/current-system/sw" ];

      serviceConfig = {
        ExecStart = pkgs.writeShellScript "uptight-agent-start" (uptightLib.startScriptText {
          exec = "${lib.getExe cfg.package} run -c /etc/uptight/agent.yaml";
          credentials = envCredentials;
        });
        # the start script would otherwise tag the journal uptight-agent-start
        SyslogIdentifier = "uptight-agent";
        LoadCredential = uptightLib.loadCredentials (envCredentials ++ [ secretsCredential ]);
        # no leading "-": the operator named this file, so a missing one is a typo
        # or a secret delivered late; the start fails and Restart= retries
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;

        # Root reads /proc for every user and runs `pm2 jlist` as each pm2
        # daemon's own user; it runs no other commands and opens no port.
        User = "root";
        Restart = "always";
        RestartSec = 5;
        # Exit 78 (EX_CONFIG) means agent.yaml needs editing (the journal names
        # the key): fix the configuration and switch again.
        RestartPreventExitStatus = 78;
        # Creates /var/lib/uptight-agent (agent.key, assignment.json, buffer/).
        StateDirectory = "uptight-agent";
        StateDirectoryMode = "0700";
        ProtectSystem = "full";
        # Must stay off: the agent switches to the pm2 daemon's user for pm2 jlist.
        NoNewPrivileges = false;
      };
    };
  };
}
