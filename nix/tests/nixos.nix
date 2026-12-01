# checks.<linux system>.nixos: hub (with a local PostgreSQL), web and agent on
# one VM, a hub and web serving the LAN over built-in https on a second, and
# an agent with no enrollment token on a third. Needs KVM:
#   nix build -L .#checks.x86_64-linux.nixos
{ self, pkgs, version }:
let
  # Test-only tokens (16+ characters, as internal/config/server.go requires).
  # A test may put them in the store; the modules never do.
  apiToken = "test-api-token-0123456789";
  enrollToken = "test-enroll-0123456789abcdef";
  apiTokenFile = pkgs.writeText "uptight-api-token" apiToken;
  enrollFile = pkgs.writeText "uptight-enrollment-token" enrollToken;

  # a pm2 app the agent should discover
  helloJs = pkgs.writeText "hello.js" "setInterval(() => {}, 1000);";

  api = "http://127.0.0.1:8090/api/v1";
  auth = "-H 'Authorization: Bearer ${apiToken}'";
in
pkgs.testers.runNixOSTest {
  name = "uptight";

  nodes.central = { pkgs, ... }: {
    imports = [ self.nixosModules.default ];
    networking.hostName = "central";
    environment.systemPackages = [ pkgs.curl pkgs.jq pkgs.pm2 pkgs.nodejs_22 ];
    users.users.app = { isNormalUser = true; };
    virtualisation.memorySize = 2048;

    services.uptight = {
      enable = true;
      database.createLocally = true;
      apiTokenFile = "${apiTokenFile}";
      enrollmentTokenFile = "${enrollFile}";
      # a Nix path, so the build runs `uptight validate` on it
      configDir = ./fixtures/uptight-config;
      # built-in sign-in is the default, and there the API token opens /api/
      # only with this; the subtests below read the API with it
      settings.auth.api_token_access = "admin";
    };

    # defaults: built-in sign-in at http://localhost:8091 (the hub's
    # public_url default for a loopback uptight-web), with the relay token
    # and secret key the hub generates and the hub's apiUrl
    services.uptight-web = {
      enable = true;
      statusListen = "127.0.0.1:8092";
    };

    services.uptight-agent = {
      enable = true;
      centralUrl = "http://localhost:8090";
      enrollmentTokenFile = "${enrollFile}";
      settings = {
        allow_insecure_http = true;
        aws_metadata = false;
        # keeps the pm2 step fast without KVM
        discovery_interval = "15s";
      };
    };
  };

  # the LAN recipe: an https public_url and uptight-web on every address,
  # which then serves https itself with a self-signed certificate
  nodes.lan = { pkgs, ... }: {
    imports = [ self.nixosModules.default ];
    networking.hostName = "lan";
    environment.systemPackages = [ pkgs.curl pkgs.jq ];
    virtualisation.memorySize = 1536;

    services.uptight = {
      enable = true;
      database.createLocally = true;
      apiTokenFile = "${apiTokenFile}";
      settings.public_url = "https://lan:8091";
    };

    services.uptight-web = {
      enable = true;
      listen = "0.0.0.0:8091";
      openFirewall = true;
    };
  };

  # no token and no agent.key: exit 78, not restarted
  nodes.bare = { ... }: {
    imports = [ self.nixosModules.uptight-agent ];
    services.uptight-agent = {
      enable = true;
      centralUrl = "http://central:8090";
      settings = {
        allow_insecure_http = true;
        aws_metadata = false;
      };
    };
  };

  testScript = ''
    import json

    start_all()

    with subtest("hub answers /healthz with its local database"):
        central.wait_for_unit("postgresql.target")
        central.wait_for_unit("uptight.service")
        central.wait_until_succeeds("curl -fsS http://127.0.0.1:8090/healthz")
        user = central.succeed("systemctl show -P User uptight.service").strip()
        assert user == "uptight", user

    with subtest("agent.yaml is root 0600 and holds no token"):
        central.wait_for_unit("uptight-agent.service")
        mode = central.succeed("stat -c '%u %g %a' /etc/uptight/agent.yaml").strip()
        assert mode == "0 0 600", mode
        central.fail("grep -F ${enrollToken} /etc/uptight/agent.yaml")
        central.fail("grep -rF ${enrollToken} /etc/systemd/system/uptight-agent.service")

    with subtest("agent enrols as central"):
        central.wait_until_succeeds(
            "curl -fsS ${auth} ${api}/agents | jq -e 'length == 1'", timeout=120
        )
        agents = json.loads(central.succeed("curl -fsS ${auth} ${api}/agents"))
        host = agents[0]["display_host"]
        assert host == "central", host
        assert agents[0]["version"] == "${version}", agents[0]["version"]
        central.wait_until_succeeds(f"curl -fsS ${auth} ${api}/checks/{host}:agent", timeout=120)

    with subtest("agent state, PATH and journal identifier"):
        central.succeed("test -s /var/lib/uptight-agent/agent.key")
        state_mode = central.succeed("stat -c %a /var/lib/uptight-agent").strip()
        assert state_mode == "700", state_mode
        central.fail("journalctl -u uptight-agent --no-pager | grep -F 'executable file not found'")
        central.succeed("journalctl -t uptight-agent --no-pager | grep -F 'uptight-agent starting'")

    with subtest("agent discovers a pm2 app via the system-wide pm2"):
        central.succeed("su - app -c 'pm2 start ${helloJs} --name hello'")
        # pm2 apps are watched automatically, so the app becomes a check
        # (not a /discovered item); without KVM, pm2 jlist can hit the
        # agent's 15s command timeout a few times first
        central.wait_until_succeeds(f"curl -fsS ${auth} ${api}/checks/{host}:pm2:hello", timeout=300)
        central.fail("journalctl -u uptight-agent --no-pager | grep -F 'no pm2 binary found'")

    with subtest("generated sign-in key and relay token"):
        central.succeed("systemctl is-active uptight-keygen.service")
        for name in ["auth-secret-key", "web-token"]:
            mode = central.succeed(f"stat -c '%U %a' /var/lib/uptight/{name}").strip()
            assert mode == "uptight 600", mode
        central.fail("grep -rF \"$(cat /var/lib/uptight/web-token)\" /etc/systemd/system/uptight-web.service")

    with subtest("web signs people in itself; status page listens"):
        central.wait_for_unit("uptight-web.service")
        central.wait_until_succeeds("curl -fsS http://127.0.0.1:8091/auth/login")
        # an identity header no longer signs anyone in
        out = central.succeed(
            "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'X-Forwarded-User: alice' http://127.0.0.1:8091/"
        ).strip()
        assert out.startswith("303 ") and "/auth/login" in out, out
        central.wait_for_open_port(8092)
        dynamic = central.succeed("systemctl show -P DynamicUser uptight-web.service").strip()
        assert dynamic == "yes", dynamic

    with subtest("the hub logs the first admin's setup link, which opens"):
        # JSON lines: the WARN carries setup_url, username and expires_at
        central.wait_until_succeeds(
            "journalctl -u uptight -o cat | grep -F setup_url", timeout=120
        )
        line = central.succeed(
            "journalctl -u uptight -o cat | grep -F setup_url | tail -n 1"
        ).strip()
        logged = json.loads(line)
        url = logged["setup_url"]
        assert url.startswith("http://localhost:8091/auth/setup#"), url
        assert logged["username"] == "admin", logged
        page = url.split("#", 1)[0]
        central.succeed(f"curl -fsS -o /dev/null '{page}'")

    with subtest("the first admin's setup link from the CLI"):
        central.fail("su - app -c 'uptight-hub users list'")
        link = central.succeed("uptight-hub users setup-link --admin alice").strip()
        assert link.startswith("http://localhost:8091/auth/setup#"), link

    with subtest("LAN https: uptight-web serves https on its own port"):
        lan.wait_for_unit("uptight.service")
        lan.wait_for_unit("uptight-web.service")
        lan.wait_until_succeeds(
            "journalctl -u uptight-web -o cat | grep -F 'tls certificate' | grep -F sha256", timeout=120
        )
        lan.succeed("test -s /var/lib/uptight-web/tls/self-signed-cert.pem")
        lan.wait_until_succeeds("journalctl -u uptight -o cat | grep -F setup_url", timeout=120)
        line = lan.succeed("journalctl -u uptight -o cat | grep -F setup_url | tail -n 1").strip()
        url = json.loads(line)["setup_url"]
        assert url.startswith("https://lan:8091/auth/setup#"), url
        central.wait_until_succeeds("curl -kfsS -o /dev/null https://lan:8091/auth/login", timeout=120)
        # plain http on the same port goes to public_url
        out = central.succeed(
            "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://lan:8091/auth/login"
        ).strip()
        assert out == "308 https://lan:8091/auth/login", out
        central.succeed("curl -kfsS -o /dev/null '" + url.split("#", 1)[0] + "'")

    with subtest("operators' tools"):
        out = central.succeed("uptight-agent version").strip()
        assert out == "uptight-agent ${version}", out
        out = central.succeed("uptight version").strip()
        assert out == "uptight ${version}", out
        # root, default -c /etc/uptight/agent.yaml
        central.succeed("uptight-agent test")

    with subtest("an agent with no token exits 78 and is not restarted"):
        bare.wait_until_succeeds("systemctl show -P ExecMainStatus uptight-agent.service | grep -x 78")
        bare.sleep(12)
        restarts = bare.succeed("systemctl show -P NRestarts uptight-agent.service").strip()
        assert restarts == "0", restarts
        bare.succeed("journalctl -u uptight-agent --no-pager | grep -F 'enrollment_token is required'")
  '';
}
