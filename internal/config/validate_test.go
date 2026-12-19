package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/secrets"
)

const okCheck = "checks:\n  - name: c1\n    type: http\n    env: prod\n    severity: critical\n    url: https://x.example.com\n"
const okChannel = "channels:\n  - name: s1\n    type: slack\n    webhook_url: https://hooks.example.com/x\n"
const okRule = "alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n"

func TestValidate(t *testing.T) {
	flow := func(steps string) string {
		return okChannel + okRule + "checks:\n  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n    steps:\n" + steps
	}
	chk := func(extra string) string {
		return okChannel + okRule + "checks:\n  - name: c\n    env: prod\n    severity: info\n" + extra
	}
	for _, tc := range []struct {
		name, yaml, wantProblem, wantWarning string
	}{
		{name: "bad check name", yaml: okChannel + okRule + "checks:\n  - name: Bad_Name\n    type: ping\n    env: p\n    severity: info\n    host: h\n",
			wantProblem: `a.yaml: check "Bad_Name": name: name must match ^[a-z0-9][a-z0-9._-]{0,62}$`},
		{name: "bad channel name", yaml: "channels:\n  - name: -x\n    type: slack\n    webhook_url: u\n" + okRule,
			wantProblem: `channel "-x": name: name must match`},
		{name: "bad rule name", yaml: okChannel + "alert_rules:\n  - name: R!\n    match: {}\n    channels: [s1]\n",
			wantProblem: `rule "R!": name: name must match`},
		{name: "bad service name", yaml: chk("    type: ping\n    host: h\n    services: [Good, bad name]\n"),
			wantProblem: `check "c": services[1]: name must match`},
		{name: "duplicate check", yaml: okChannel + okRule + okCheck + "  - name: c1\n    type: ping\n    host: h\n    env: p\n    severity: info\n",
			wantProblem: `check "c1": name: duplicate name (also in a.yaml)`},
		{name: "duplicate channel", yaml: okChannel + "  - name: s1\n    type: webhook\n    url: http://x\n" + okRule,
			wantProblem: `channel "s1": name: duplicate name (also in a.yaml)`},
		{name: "duplicate rule", yaml: okChannel + okRule + "  - name: r1\n    match: {}\n    channels: [s1]\n",
			wantProblem: `rule "r1": name: duplicate name (also in a.yaml)`},
		{name: "reserved", yaml: okChannel + okRule + "checks:\n  - name: uptight-config\n    type: ping\n    host: h\n    env: p\n    severity: info\n",
			wantProblem: `name: name "uptight-config" is reserved`},
		{name: "unknown check type", yaml: chk("    type: smtp\n"),
			wantProblem: `check "c": unknown type "smtp" (known: http, http-flow, tcp, ping, cert, dns)`},
		{name: "unknown channel type", yaml: "channels:\n  - name: s1\n    type: sms\n" + okRule,
			wantProblem: `channel "s1": unknown type "sms" (known: slack, email, pushover, ntfy, webhook)`},
		{name: "missing env", yaml: okChannel + okRule + "checks:\n  - name: c\n    type: ping\n    host: h\n    severity: info\n",
			wantProblem: `check "c": env is required`},
		{name: "missing severity", yaml: okChannel + okRule + "checks:\n  - name: c\n    type: ping\n    host: h\n    env: p\n",
			wantProblem: `check "c": severity is required`},
		{name: "bad severity", yaml: okChannel + okRule + "checks:\n  - name: c\n    type: ping\n    host: h\n    env: p\n    severity: fatal\n",
			wantProblem: `severity must be one of critical, warning, info`},
		{name: "http url empty", yaml: chk("    type: http\n"),
			wantProblem: `check "c": url: url must be an absolute http or https URL`},
		{name: "http url scheme", yaml: chk("    type: http\n    url: ftp://x\n"),
			wantProblem: `url: url must be an absolute http or https URL`},
		{name: "flow step url", yaml: flow("      - get: not-a-url\n"),
			wantProblem: `steps[0].url: url must be an absolute http or https URL`},
		{name: "flow url with var is fine", yaml: flow("      - get: https://x.example.com/\n        extract: {t: \"input @value\"}\n      - get: https://x.example.com/${t}\n")},
		{name: "flow no steps", yaml: okChannel + okRule + "checks:\n  - name: f\n    type: http-flow\n    env: p\n    severity: info\n",
			wantProblem: `check "f": steps: at least one step is required`},
		{name: "flow var before extract", yaml: flow("      - get: https://x.example.com/\n      - get: https://x.example.com/\n      - post: https://x.example.com/login\n        form: {user: \"${csrf}\"}\n"),
			wantProblem: `steps[2].form.user: variable "csrf" is not extracted by an earlier step`},
		{name: "flow var in same step", yaml: flow("      - get: https://x.example.com/\n        extract: {csrf: \"input @value\"}\n        headers: {X: \"${csrf}\"}\n"),
			wantProblem: `steps[0].headers.X: variable "csrf" is not extracted by an earlier step`},
		{name: "flow var from earlier step ok", yaml: flow("      - get: https://x.example.com/\n        extract: {csrf: \"input @value\"}\n      - post: https://x.example.com/\n        form: {c: \"${csrf}\"}\n")},
		{name: "bad body_regex", yaml: chk("    type: http\n    url: http://x\n    expect: {body_regex: \"(\"}\n"),
			wantProblem: `expect.body_regex: error parsing regexp`},
		{name: "bad flow body_regex", yaml: flow("      - get: http://x\n        expect: {body_regex: \"[\"}\n"),
			wantProblem: `steps[0].expect.body_regex: error parsing regexp`},
		{name: "zip on tcp", yaml: chk("    type: tcp\n    host: h\n    port: 80\n    expect: {zip: true}\n"),
			wantProblem: `expect.zip: only http and http-flow checks support expect.zip`},
		{name: "zip at top of http-flow", yaml: okChannel + okRule + "checks:\n  - name: f\n    type: http-flow\n    env: p\n    severity: info\n    expect: {zip: true}\n    steps:\n      - get: http://x\n",
			wantProblem: `expect.zip: set expect.zip on a step in an http-flow check`},
		{name: "zip on head request", yaml: chk("    type: http\n    url: http://x\n    method: HEAD\n    expect: {zip: true}\n"),
			wantProblem: `expect.zip: HEAD requests have no response body to validate as a zip`},
		{name: "zip on flow head step", yaml: flow("      - head: http://x\n        expect: {zip: true}\n"),
			wantProblem: `steps[0].expect.zip: HEAD requests have no response body to validate as a zip`},
		{name: "zip on http ok", yaml: chk("    type: http\n    url: http://x\n    expect: {status: 200, zip: true}\n")},
		{name: "zip on flow step ok", yaml: flow("      - get: http://x\n        expect: {status: 200, zip: true}\n")},
		{name: "bad json path", yaml: chk("    type: http\n    url: http://x\n    expect:\n      json: {\"$.[\": \"x\"}\n"),
			wantProblem: `expect.json."$.[":`},
		{name: "bad extract", yaml: flow("      - get: http://x\n        extract: {csrf: \"regex:abc\"}\n"),
			wantProblem: `steps[0].extract.csrf: regex must have a capture group`},
		{name: "tcp no host", yaml: chk("    type: tcp\n    port: 22\n"), wantProblem: `check "c": host: host is required`},
		{name: "cert no host", yaml: chk("    type: cert\n"), wantProblem: `host: host is required`},
		{name: "ping no host", yaml: chk("    type: ping\n"), wantProblem: `host: host is required`},
		{name: "dns no host", yaml: chk("    type: dns\n"), wantProblem: `host: host is required`},
		{name: "tcp port zero", yaml: chk("    type: tcp\n    host: h\n"), wantProblem: `port: port must be 1-65535`},
		{name: "tcp port high", yaml: chk("    type: tcp\n    host: h\n    port: 70000\n"), wantProblem: `port: port must be 1-65535`},
		{name: "cert port high", yaml: chk("    type: cert\n    host: h\n    port: 65536\n"), wantProblem: `port: port must be 1-65535`},
		{name: "cert default port ok", yaml: chk("    type: cert\n    host: h\n")},
		{name: "dns bad record", yaml: chk("    type: dns\n    host: h\n    record: SRV\n"), wantProblem: `record: record must be one of A, AAAA, CNAME, MX, TXT`},
		{name: "fail threshold", yaml: chk("    type: ping\n    host: h\n    fail_threshold: 0\n"), wantProblem: `fail_threshold must be >= 1`},
		{name: "recovery threshold", yaml: chk("    type: ping\n    host: h\n    recovery_threshold: 0\n"), wantProblem: `recovery_threshold must be >= 1`},
		{name: "interval", yaml: chk("    type: ping\n    host: h\n    interval: 0s\n"), wantProblem: `interval must be > 0`},
		{name: "timeout", yaml: chk("    type: ping\n    host: h\n    timeout: -1s\n"), wantProblem: `timeout must be > 0`},
		{name: "max redirects", yaml: chk("    type: http\n    url: http://x\n    max_redirects: -1\n"), wantProblem: `max_redirects must be >= 0`},
		{name: "defaults cert_warn_days 0", yaml: "defaults:\n  cert_warn_days: 0\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: cert_warn_days: cert_warn_days must be between 1 and 3650`},
		{name: "by_type cert_warn_days negative", yaml: "defaults:\n  by_type:\n    http:\n      cert_warn_days: -1\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: by_type.http.cert_warn_days: cert_warn_days must be between 1 and 3650`},
		{name: "override cert_warn_days too big", yaml: "defaults:\n  overrides:\n    - match: { env: prod }\n      cert_warn_days: 3651\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: overrides[0].cert_warn_days: cert_warn_days must be between 1 and 3650`},
		{name: "defaults cert_warn_days ok", yaml: "defaults:\n  cert_warn_days: 14\n  by_type:\n    cert:\n      cert_warn_days: 3650\n  overrides:\n    - match: { env: prod }\n      cert_warn_days: 1\n" + okChannel + okRule + okCheck},
		{name: "forecast_warn_days too big", yaml: "defaults:\n  by_type:\n    disk:\n      forecast_warn_days: 91\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: by_type.disk.forecast_warn_days: forecast_warn_days must be between 0 (off) and 90`},
		{name: "forecast_warn_days ok", yaml: "defaults:\n  by_type:\n    disk:\n      forecast_warn_days: 7\n  overrides:\n    - match: { env: prod }\n      forecast_warn_days: 0\n" + okChannel + okRule + okCheck},
		{name: "forecast_warn_days on another type", yaml: "defaults:\n  by_type:\n    http:\n      forecast_warn_days: 7\n" + okChannel + okRule + okCheck,
			wantWarning: `defaults: by_type.http.forecast_warn_days: acts on disk checks only; it does nothing here`},
		{name: "cert warn_days 0", yaml: chk("    type: http\n    url: https://x\n    cert: { warn_days: 0 }\n"),
			wantProblem: `check "c": cert.warn_days: warn_days must be between 1 and 3650`},
		{name: "cert warn_days negative", yaml: chk("    type: http\n    url: https://x\n    cert: { warn_days: -3 }\n"),
			wantProblem: `check "c": cert.warn_days: warn_days must be between 1 and 3650`},
		{name: "cert warn_days too big", yaml: chk("    type: cert\n    host: h\n    cert: { warn_days: 3651 }\n"),
			wantProblem: `check "c": cert.warn_days: warn_days must be between 1 and 3650`},
		{name: "cert warn_days ok", yaml: chk("    type: http\n    url: https://x\n    cert: { warn_days: 14 }\n")},
		{name: "cert_warn_days on a check", yaml: chk("    type: http\n    url: https://x\n    cert_warn_days: 14\n"),
			wantProblem: `check "c": cert_warn_days: set cert_warn_days under defaults; on a check use cert.warn_days`},
		{name: "defaults max_ms 0", yaml: "defaults:\n  max_ms: 0\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: max_ms: max_ms must be between 1 and 3600000`},
		{name: "by_type max_ms negative", yaml: "defaults:\n  by_type:\n    http:\n      max_ms: -5\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: by_type.http.max_ms: max_ms must be between 1 and 3600000`},
		{name: "override max_ms too big", yaml: "defaults:\n  overrides:\n    - match: { env: prod }\n      max_ms: 3600001\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: overrides[0].max_ms: max_ms must be between 1 and 3600000`},
		{name: "defaults max_ms at the limit", yaml: "defaults:\n  timeout: 2h\n  max_ms: 3600000\n" + okChannel + okRule + okCheck},
		{name: "max_ms on a check", yaml: chk("    type: http\n    url: https://x\n    max_ms: 16000\n"),
			wantProblem: `check "c": max_ms: set max_ms under defaults; on a check use expect.max_ms (in a flow, on each step)`},
		{name: "retry_interval negative", yaml: chk("    type: http\n    url: https://x\n    retry_interval: -1s\n"),
			wantProblem: `check "c": retry_interval must be >= 0 (0s turns it off)`},
		{name: "defaults retry_interval negative", yaml: "defaults:\n  retry_interval: -5s\n" + okChannel + okRule + okCheck,
			wantProblem: `defaults: retry_interval: retry_interval must be >= 0 (0s turns it off)`},
		{name: "retry_interval not below interval warns", yaml: chk("    type: http\n    url: https://x\n    interval: 10s\n    retry_interval: 10s\n"),
			wantWarning: `a.yaml: check "c": retry_interval 10s is not below interval 10s, so failing checks keep 10s (set a shorter retry_interval, or 0s to turn it off)`},
		{name: "retry_interval ok and 0s opt-out", yaml: "defaults:\n  retry_interval: 15s\n" + chk("    type: http\n    url: https://x\n    interval: 10s\n    retry_interval: 0s\n")},
		{name: "agent_check retry_interval supported and warns if >= interval",
			yaml:        okChannel + okRule + "agent_checks:\n  - name: redis\n    kind: tcp\n    target: 127.0.0.1:6379\n    severity: critical\n    on: { tags: { role: cache } }\n    retry_interval: 30s\n",
			wantWarning: `a.yaml: agent_check "redis": retry_interval 30s is not below interval 30s, so failing checks keep 30s (set a shorter retry_interval, or 0s to turn it off)`},
		{name: "by_type heartbeat retry_interval warns",
			yaml:        "defaults:\n  by_type:\n    agent:\n      retry_interval: 5s\n" + okChannel + okRule + okCheck,
			wantWarning: `defaults: by_type.agent.retry_interval: heartbeat checks are evaluated on central sweep, not scheduled; it does nothing here`},
		{name: "basic_auth without username", yaml: chk("    type: http\n    url: https://x\n    basic_auth: { password: \"${secret:p}\" }\n"),
			wantProblem: `check "c": basic_auth.username: username is required`},
		{name: "basic_auth username with colon", yaml: chk("    type: http\n    url: https://x\n    basic_auth: { username: \"a:b\", password: \"${secret:p}\" }\n"),
			wantProblem: `check "c": basic_auth.username: username must not contain ":"`},
		{name: "basic_auth without password", yaml: chk("    type: http\n    url: https://x\n    basic_auth: { username: u }\n"),
			wantProblem: `check "c": basic_auth.password: password is required (write password: "" for a username-only login)`},
		{name: "basic_auth with Authorization header", yaml: chk("    type: http\n    url: https://x\n    headers: { authorization: \"Bearer x\" }\n    basic_auth: { username: u, password: \"${secret:p}\" }\n"),
			wantProblem: `check "c": basic_auth: use basic_auth or an Authorization header, not both`},
		{name: "flow step basic_auth with Authorization header", yaml: flow("      - get: https://x\n        headers: { Authorization: y }\n        basic_auth: { username: u, password: \"${secret:p}\" }\n"),
			wantProblem: `check "f": steps[0].basic_auth: use basic_auth or an Authorization header, not both`},
		{name: "flow check-level basic_auth with step Authorization header",
			yaml:        okChannel + okRule + "checks:\n  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n    basic_auth: { username: u, password: \"${secret:p}\" }\n    steps:\n      - get: https://x\n        headers: { Authorization: \"Bearer t\" }\n",
			wantProblem: `check "f": steps[0].headers: use basic_auth or an Authorization header, not both (basic_auth is set on the check)`},
		{name: "flow check-level basic_auth with flow variable",
			yaml:        okChannel + okRule + "checks:\n  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n    basic_auth: { username: u, password: \"${tok}\" }\n    steps:\n      - get: https://x\n        extract: { tok: \"header:X-Tok\" }\n",
			wantProblem: `check "f": basic_auth.password: variable "tok" is not extracted by an earlier step; flow variables only work in a step's own basic_auth`},
		{name: "basic_auth redacted placeholder", yaml: chk("    type: http\n    url: https://x\n    basic_auth: { username: u, password: \"[redacted]\" }\n"),
			wantProblem: `check "c": basic_auth.password: "[redacted]" stands for a stored password; it is kept only when you edit the same UI check with the same username and URL host, so type the password or use ${secret:name}`},
		{name: "flow step basic_auth redacted placeholder", yaml: flow("      - get: https://x\n        basic_auth: { username: u, password: '[redacted]' }\n"),
			wantProblem: `check "f": steps[0].basic_auth.password: "[redacted]" stands for a stored password`},
		{name: "basic_auth on tcp", yaml: chk("    type: tcp\n    host: h\n    port: 22\n    basic_auth: { username: u, password: \"${secret:p}\" }\n"),
			wantProblem: `check "c": basic_auth: only http and http-flow checks support basic_auth`},
		{name: "basic_auth literal password", yaml: chk("    type: http\n    url: https://x\n    basic_auth: { username: u, password: hunter2 }\n"),
			wantWarning: `a.yaml: check "c": basic_auth.password: literal password; store it as a secret and write ${secret:name}`},
		{name: "hand-encoded Basic header", yaml: chk("    type: http\n    url: https://x\n    headers: { Authorization: \"Basic dTpw\" }\n"),
			wantWarning: `a.yaml: check "c": headers.Authorization: hand-encoded Basic credentials; use basic_auth (uptight encodes it)`},
		{name: "flow step basic_auth variable not extracted", yaml: flow("      - get: https://x\n        basic_auth: { username: u, password: \"${tok}\" }\n"),
			wantProblem: `check "f": steps[0].basic_auth.password: variable "tok" is not extracted by an earlier step`},
		{name: "defaults threshold", yaml: "defaults: {fail_threshold: 0}\n" + okChannel + okRule, wantProblem: `defaults: fail_threshold: fail_threshold must be >= 1`},
		{name: "pushover priority", yaml: "channels:\n  - name: p\n    type: pushover\n    token: t\n    user_key: u\n    priority: 3\n" + "alert_rules:\n  - name: r\n    channels: [p]\n",
			wantProblem: `channel "p": priority: priority must be between -2 and 2`},
		{name: "unknown rule channel", yaml: okChannel + "alert_rules:\n  - name: r1\n    match: {}\n    channels: [nope]\n",
			wantProblem: `rule "r1": channels: unknown channel "nope"`},
		{name: "unknown extra channel", yaml: chk("    type: ping\n    host: h\n    extra_channels: [nope]\n"),
			wantProblem: `check "c": extra_channels[0]: channels: unknown channel "nope"`},
		{name: "slack webhook_url", yaml: "channels:\n  - name: s\n    type: slack\n" + "alert_rules:\n  - name: r\n    channels: [s]\n",
			wantProblem: `channel "s": webhook_url is required`},
		{name: "email tls and starttls", yaml: "channels:\n  - name: e\n    type: email\n    smtp_host: smtp.example.com\n    from: a@example.com\n    to: b@example.com\n    tls: true\n    starttls: true\n" + "alert_rules:\n  - name: r\n    channels: [e]\n",
			wantProblem: `channel "e": tls and starttls cannot both be true (tls is TLS from the start, port 465; starttls upgrades a plain connection, port 587)`},
		{name: "email port 465 and starttls", yaml: "channels:\n  - name: e\n    type: email\n    smtp_host: smtp.example.com\n    smtp_port: 465\n    from: a@example.com\n    to: b@example.com\n    starttls: true\n" + "alert_rules:\n  - name: r\n    channels: [e]\n",
			wantProblem: `channel "e": tls and starttls cannot both be true (tls is TLS from the start, port 465; starttls upgrades a plain connection, port 587)`},
		{name: "webhook url", yaml: "channels:\n  - name: w\n    type: webhook\n" + "alert_rules:\n  - name: r\n    channels: [w]\n",
			wantProblem: `channel "w": url is required`},
		{name: "email smtp_host", yaml: "channels:\n  - name: e\n    type: email\n    from: a@b\n    to: c@d\n" + "alert_rules:\n  - name: r\n    channels: [e]\n",
			wantProblem: `channel "e": smtp_host is required`},
		{name: "email from", yaml: "channels:\n  - name: e\n    type: email\n    smtp_host: h\n    to: c@d\n" + "alert_rules:\n  - name: r\n    channels: [e]\n",
			wantProblem: `channel "e": from is required`},
		{name: "email to", yaml: "channels:\n  - name: e\n    type: email\n    smtp_host: h\n    from: a@b\n" + "alert_rules:\n  - name: r\n    channels: [e]\n",
			wantProblem: `channel "e": to is required`},
		{name: "pushover token", yaml: "channels:\n  - name: p\n    type: pushover\n    user_key: u\n" + "alert_rules:\n  - name: r\n    channels: [p]\n",
			wantProblem: `channel "p": token is required`},
		{name: "pushover user_key", yaml: "channels:\n  - name: p\n    type: pushover\n    token: t\n" + "alert_rules:\n  - name: r\n    channels: [p]\n",
			wantProblem: `channel "p": user_key is required`},
		{name: "rule without channels", yaml: okChannel + "alert_rules:\n  - name: r1\n    match: {}\n",
			wantProblem: `rule "r1": channels: at least one channel is required`},
		{name: "silence rule without replace refused", yaml: okChannel + okRule + "  - name: r2\n    match: {env: dev}\n",
			wantProblem: `rule "r2": channels: at least one channel is required`},
		{name: "silence rule valid", yaml: okChannel + okRule + "  - name: r2\n    match: {env: dev}\n    replace: true\n"},
		{name: "silence rule cannot have escalation", yaml: okChannel +
			"escalations:\n  - name: e1\n    steps:\n      - after: 0s\n        notify: [s1]\n" +
			"alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n  - name: s\n    match: {env: dev}\n    replace: true\n    escalation: e1\n",
			wantProblem: `rule "s": escalation: cannot set an escalation on a silence rule (channels is empty)`},
		{name: "silence rule with remind_every warns", yaml: okChannel + okRule + "  - name: r2\n    match: {env: dev}\n    replace: true\n    remind_every: 30m\n",
			wantWarning: `a.yaml: rule "r2": remind_every: ignored on a silence rule (channels is empty)`},
		{name: "empty silence rule does not catch internal alerts", yaml: okChannel + "alert_rules:\n  - name: r1\n    match: {}\n    replace: true\n",
			wantWarning: `alert_rules: no rule with an empty match; uptight's own alerts will go to every channel`},
		{name: "empty silence rule warns", yaml: okChannel + "alert_rules:\n  - name: r1\n    match: {}\n    replace: true\n",
			wantWarning: `a.yaml: rule "r1": match: empty match silences every non-internal check; internal alerts are never silenced`},
		{name: "secret missing is a warning", yaml: "channels:\n  - name: s1\n    type: slack\n    webhook_url: ${secret:nope_x}\n" + okRule,
			wantWarning: `a.yaml: channel "s1": secret "nope_x" not available here`},
		{name: "no catch-all rule", yaml: okChannel + "alert_rules:\n  - name: r1\n    match: {env: prod}\n    channels: [s1]\n",
			wantWarning: `alert_rules: no rule with an empty match; uptight's own alerts will go to every channel`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeDir(t, map[string]string{"a.yaml": tc.yaml})
			cfg, err := LoadDir(dir)
			require.NoError(t, err)
			warns, err := Validate(cfg, ValidateOptions{})
			switch {
			case tc.wantProblem != "":
				require.ErrorContains(t, err, tc.wantProblem)
				var ve *ValidationError
				require.ErrorAs(t, err, &ve)
			case tc.wantWarning != "":
				require.NoError(t, err)
				require.Contains(t, warns, tc.wantWarning)
			default:
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateCheckCertWarnDaysOneProblem(t *testing.T) {
	yaml := okChannel + okRule + "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x\n    cert_warn_days: 0\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{})
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	require.Equal(t, []string{`a.yaml: check "c": cert_warn_days: set cert_warn_days under defaults; on a check use cert.warn_days`}, ve.Problems)
}

func TestValidateCheckMaxMSOneProblem(t *testing.T) {
	yaml := okChannel + okRule + "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x\n    max_ms: 0\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{})
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	require.Equal(t, []string{`a.yaml: check "c": max_ms: set max_ms under defaults; on a check use expect.max_ms (in a flow, on each step)`}, ve.Problems)
}

func TestValidateCertWarnDaysOnTypesWithoutCerts(t *testing.T) {
	yaml := "defaults: { cert_warn_days: 3, by_type: { tcp: { cert_warn_days: 9 } } }\n" + okChannel + okRule +
		"checks:\n  - name: t\n    type: tcp\n    env: prod\n    severity: info\n    host: h\n    port: 22\n" +
		"  - name: d\n    type: dns\n    env: prod\n    severity: info\n    host: example.com\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
	for _, w := range warns {
		require.NotContains(t, w, "cert_warn_days")
	}
}

func TestValidateSkipRefs(t *testing.T) {
	yaml := okCheck + "    extra_channels: [nope]\n" + "alert_rules:\n  - name: r1\n    match: {}\n    channels: [nope]\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{})
	require.ErrorContains(t, err, `unknown channel "nope"`)
	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)
}

func TestValidateStrictSecrets(t *testing.T) {
	yaml := "channels:\n  - name: s1\n    type: slack\n    webhook_url: ${secret:strict_missing}\n" + okRule
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{StrictSecrets: true})
	require.ErrorContains(t, err, `a.yaml: channel "s1": webhook_url: secret "strict_missing" not available here`)
	require.Empty(t, warns)
}

func TestValidateReportsAllProblems(t *testing.T) {
	yaml := okChannel + okRule + "checks:\n  - name: BAD\n    type: ping\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{})
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	require.Len(t, ve.Problems, 4) // name, env, severity, host
	require.Contains(t, err.Error(), "\n")
}

func TestValidateBasicIsClean(t *testing.T) {
	for _, s := range []string{"slack_alerts_url", "slack_alerts_prod_url", "pushover_token", "pushover_user", "portal_user", "portal_pass"} {
		t.Setenv(secrets.EnvName(s), "v-"+s)
	}
	cfg, err := LoadDir("testdata/basic")
	require.NoError(t, err)
	res, err := secrets.NewResolver("")
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{Secrets: res, StrictSecrets: true})
	require.NoError(t, err)
	require.Empty(t, warns)
}

func TestValidateMaintenance(t *testing.T) {
	const oneOff = "    start: 2026-11-20T02:00:00Z\n    end: 2026-11-20T04:00:00Z\n"
	win := func(body string) string { return okChannel + okRule + "maintenance:\n  - name: w\n" + body }
	tgt := "    targets: [{check: \"pg-*\"}]\n"
	rep := func(r string) string { return win(tgt + "    repeat: {" + r + "}\n") }
	long := strings.Repeat("x", 501)
	for _, tc := range []struct{ name, yaml, want string }{
		{"valid one-off", win(tgt + oneOff), ""},
		{"valid repeat", rep(`days: [sat, sun], at: "23:30", duration: 168h, timezone: Europe/London`), ""},
		{"valid tags and server", win("    targets: [{server: \"db-*\"}, {tags: {role: [db, cache]}}]\n" + oneOff), ""},
		{"bad name", okChannel + okRule + "maintenance:\n  - name: Bad!\n" + tgt + oneOff, `maintenance "Bad!": name: name must match`},
		{"duplicate", win(tgt+oneOff) + "  - name: w\n" + tgt + oneOff, `maintenance "w": name: duplicate name (also in a.yaml)`},
		{"reason", win("    reason: " + long + "\n" + tgt + oneOff), `maintenance "w": reason: at most 500 bytes`},
		{"no targets", win(oneOff), `maintenance "w": targets: at least one target is required`},
		{"empty target", win("    targets: [{}]\n" + oneOff), `maintenance "w": targets[0]: set exactly one of check, server, service or tags`},
		{"empty tags map is unset", win("    targets: [{tags: {}}]\n" + oneOff), `maintenance "w": targets[0]: set exactly one of check, server, service or tags`},
		{"two fields", win("    targets: [{check: a}, {check: a, server: b}]\n" + oneOff), `maintenance "w": targets[1]: set exactly one of check, server, service or tags`},
		{"tag no values", win("    targets: [{tags: {role: []}}]\n" + oneOff), `maintenance "w": targets[0].tags: every key needs at least one non-empty value`},
		{"tag empty value", win("    targets: [{tags: {role: [\"\"]}}]\n" + oneOff), `maintenance "w": targets[0].tags: every key needs at least one non-empty value`},
		{"bad check glob", win("    targets: [{check: \"[\"}]\n" + oneOff), `maintenance "w": targets[0].check: invalid glob`},
		{"bad server glob", win("    targets: [{server: \"db-[\"}]\n" + oneOff), `maintenance "w": targets[0].server: invalid glob`},
		{"unknown service", win("    targets: [{service: nope}]\n" + oneOff), `maintenance "w": targets[0].service: unknown service "nope"`},
		{"no schedule", win(tgt), `maintenance "w": set either start and end, or repeat`},
		{"start only", win(tgt + "    start: 2026-11-20T02:00:00Z\n"), `maintenance "w": set either start and end, or repeat`},
		{"both", win(tgt + oneOff + "    repeat: {at: \"02:00\", duration: 1h}\n"), `maintenance "w": set either start and end, or repeat`},
		{"end before start", win(tgt + "    start: 2026-11-20T04:00:00Z\n    end: 2026-11-20T04:00:00Z\n"), `maintenance "w": end must be after start`},
		{"too long", win(tgt + "    start: 2026-11-01T00:00:00Z\n    end: 2026-12-01T00:00:01Z\n"), `maintenance "w": a one-off window is at most 30 days`},
		{"bad day", rep(`days: [sun, Monday], at: "02:00", duration: 1h`), `maintenance "w": repeat.days: unknown day "Monday"`},
		{"bad at", rep(`at: "24:00", duration: 1h`), `maintenance "w": repeat.at: must be HH:MM (24h)`},
		{"short at", rep(`at: "2:00", duration: 1h`), `maintenance "w": repeat.at: must be HH:MM (24h)`},
		{"zero duration", rep(`at: "02:00"`), `maintenance "w": repeat.duration: must be > 0 and <= 168h`},
		{"long duration", rep(`at: "02:00", duration: 169h`), `maintenance "w": repeat.duration: must be > 0 and <= 168h`},
		{"bad timezone", rep(`at: "02:00", duration: 1h, timezone: Mars/Olympus`), `maintenance "w": repeat.timezone: unknown time zone "Mars/Olympus"`},
		{"local timezone", rep(`at: "02:00", duration: 1h, timezone: Local`), `maintenance "w": repeat.timezone: unknown time zone "Local"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "a.yaml: "+tc.want)
			var ve *ValidationError
			require.ErrorAs(t, err, &ve)
		})
	}

	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": win("    targets: [{service: nope}]\n" + oneOff)}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)
}

func TestValidateStatusPages(t *testing.T) {
	const svcs = "services:\n  - name: portal\n    display: Portal\n    members: {checks: [c1]}\n  - name: api\n    display: API\n    members: {checks: [c1]}\n"
	page := func(name, body string) string {
		return okCheck + okChannel + okRule + svcs + "status_pages:\n  - name: " + name + "\n" + body
	}
	ok := func(extra string) string {
		return page("acme", "    title: Acme Status\n"+extra+"    services: [{service: portal}]\n")
	}
	var many strings.Builder
	many.WriteString("    title: T\n    services:\n")
	for range 51 {
		many.WriteString("      - service: portal\n")
	}
	long := strings.Repeat("é", 101)
	for _, tc := range []struct{ name, yaml, want string }{
		{"valid", ok(""), ""},
		{"valid logo and display", page("acme", "    title: Acme Status\n    logo_url: https://cdn.example.com/a.svg\n    services: [{service: portal, display: Portal}, {service: api}]\n"), ""},
		{"exactly 100 runes", page("acme", "    title: "+strings.Repeat("é", 100)+"\n    services: [{service: portal, display: "+strings.Repeat("é", 100)+"}]\n"), ""},
		{"bad name", page("Acme!", "    title: T\n    services: [{service: portal}]\n"), `status_page "Acme!": name: name must match`},
		{"duplicate", ok("") + "  - name: acme\n    title: T\n    services: [{service: portal}]\n", `status_page "acme": name: duplicate name (also in a.yaml)`},
		{"no title", page("acme", "    services: [{service: portal}]\n"), `status_page "acme": title is required`},
		{"long title", page("acme", "    title: "+long+"\n    services: [{service: portal}]\n"), `status_page "acme": title: at most 100 characters`},
		{"no services", page("acme", "    title: T\n"), `status_page "acme": services: between 1 and 50 services are required`},
		{"empty services", page("acme", "    title: T\n    services: []\n"), `status_page "acme": services: between 1 and 50 services are required`},
		{"51 services", page("acme", many.String()), `status_page "acme": services: between 1 and 50 services are required`},
		{"unknown service", page("acme", "    title: T\n    services: [{service: portal}, {service: nope}]\n"), `status_page "acme": services[1]: unknown service "nope"`},
		{"duplicate service", page("acme", "    title: T\n    services: [{service: portal}, {service: portal}]\n"), `status_page "acme": services[1]: duplicate service "portal"`},
		{"long display", page("acme", "    title: T\n    services: [{service: portal, display: "+long+"}]\n"), `status_page "acme": services[0].display: at most 100 characters`},
		{"logo space in host", ok("    logo_url: \"https://cdn example.com/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo semicolon", ok("    logo_url: \"https://cdn.example.com;script-src/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo http", ok("    logo_url: \"http://cdn.example.com/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo quote", ok("    logo_url: \"https://cdn.example.com/a'.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo angle", ok("    logo_url: \"https://cdn.example.com/<a>.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo comma", ok("    logo_url: \"https://cdn.example.com/a,b.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo tab", ok("    logo_url: \"https://cdn.example.com/a\\tb.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo no host", ok("    logo_url: \"https:///a.svg\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo relative", ok("    logo_url: /a.svg\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo unparsable", ok("    logo_url: \"https://cdn.example.com/%zz\"\n"), `status_page "acme": logo_url: must be an https URL`},
		{"logo wildcard host", ok("    logo_url: \"https://*/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL with a plain host`},
		{"logo wildcard sub", ok("    logo_url: \"https://*.example.com/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL with a plain host`},
		{"logo userinfo", ok("    logo_url: \"https://u@h/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL with a plain host`},
		{"logo ipv6", ok("    logo_url: \"https://[::1]/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL with a plain host`},
		{"logo underscore", ok("    logo_url: \"https://cdn_x.example.com/a.svg\"\n"), `status_page "acme": logo_url: must be an https URL with a plain host`},
		{"logo port ok", ok("    logo_url: \"https://cdn.example.com:8443/a.svg\"\n"), ``},
		{"reserved healthz", page("healthz", "    title: T\n    services: [{service: portal}]\n"), `status_page "healthz": name: "healthz" is reserved for status pages`},
		{"reserved new", page("new", "    title: T\n    services: [{service: portal}]\n"), `status_page "new": name: "new" is reserved for status pages`},
		{"reserved favicon", page("favicon.ico", "    title: T\n    services: [{service: portal}]\n"), `status_page "favicon.ico": name: "favicon.ico" is reserved for status pages`},
		{"reserved robots", page("robots.txt", "    title: T\n    services: [{service: portal}]\n"), `status_page "robots.txt": name: "robots.txt" is reserved for status pages`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "a.yaml: "+tc.want)
			var ve *ValidationError
			require.ErrorAs(t, err, &ve)
		})
	}

	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": page("acme", "    title: T\n    services: [{service: nope}]\n")}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)
}

func TestDeleteServiceUsedByStatusPage(t *testing.T) {
	const svc = "services:\n  - name: portal\n    display: Portal\n    members: {checks: [c1]}\n"
	const pg = "status_pages:\n  - name: acme\n    title: Acme Status\n    services: [{service: portal}]\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okCheck + okChannel + okRule + svc, "status.yaml": pg}))
	require.NoError(t, err)
	_, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)

	cfg.Services = nil // the service is deleted while the page still lists it
	_, err = Validate(cfg, ValidateOptions{})
	require.ErrorContains(t, err, `status.yaml: status_page "acme": services[0]: unknown service "portal"`)
}

func TestValidateBasicAuthNoLiteralWarning(t *testing.T) {
	const head = "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x\n"
	for name, yaml := range map[string]string{
		"empty password":  head + "    basic_auth: { username: u, password: \"\" }\n",
		"secret password": head + "    basic_auth: { username: u, password: \"${secret:p}\" }\n",
		"flow variable": "checks:\n  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n    steps:\n" +
			"      - get: https://x\n        extract: { tok: \"header:X-Tok\" }\n" +
			"      - get: https://x/2\n        basic_auth: { username: u, password: \"${tok}\" }\n",
		"redacted placeholder": head + "    basic_auth: { username: u, password: \"[redacted]\" }\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + yaml}))
			require.NoError(t, err)
			warns, err := Validate(cfg, ValidateOptions{Secrets: mapResolver{"p": "pw"}})
			if name == "redacted placeholder" {
				require.ErrorContains(t, err, `basic_auth.password: "[redacted]" stands for a stored password`)
			} else {
				require.NoError(t, err)
			}
			for _, w := range warns {
				require.NotContains(t, w, "literal password")
			}
		})
	}
}

func TestValidateBasicHeaderNoWarning(t *testing.T) {
	const head = "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x\n"
	for _, h := range []string{`"Basic ${secret:hdr}"`, `"Bearer x"`} {
		cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okChannel + okRule + head + "    headers: { Authorization: " + h + " }\n"}))
		require.NoError(t, err)
		warns, err := Validate(cfg, ValidateOptions{Secrets: mapResolver{"hdr": "x"}})
		require.NoError(t, err)
		for _, w := range warns {
			require.NotContains(t, w, "hand-encoded")
		}
	}
}

func TestValidateWarnsUnknownMatchValues(t *testing.T) {
	const check = "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x\n"
	const yaml = okChannel + check +
		"defaults:\n" +
		"  by_type:\n    external: { fail_threshold: 3 }\n    http: { fail_threshold: 3 }\n" +
		"  overrides:\n" +
		"    - match: { env: qa, type: [any, http] }\n      fail_threshold: 5\n" +
		"    - match: { severity: [high] }\n      fail_threshold: 5\n" +
		"alert_rules:\n" +
		"  - name: r1\n    match: {}\n    channels: [s1]\n" +
		"  - name: r2\n    match: { type: [all], severity: [critical], level: [critical, fatal, down] }\n    channels: [s1]\n" +
		"services:\n  - name: web\n    display: Web\n    members:\n      match:\n        - type: [agent-http, wildcard]\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{})
	require.NoError(t, err, "unknown match values are warnings, not problems")
	all := strings.Join(warns, "\n")
	for _, want := range []string{
		`defaults: by_type.external: unknown check type "external"`,
		`defaults: overrides[0].match.type: unknown check type "any" matches no check; leave type out to match every type`,
		`defaults: overrides[1].match.severity: unknown severity "high" matches no check`,
		`a.yaml: rule "r2": match.type: unknown check type "all" matches no check; leave type out to match every type`,
		`a.yaml: rule "r2": match.level: unknown level "critical" matches no alert (levels are warning, down; disk, cpu, memory and io checks show their down level as critical, so use down)`,
		`a.yaml: rule "r2": match.level: unknown level "fatal" matches no alert (levels are warning, down)`,
		`a.yaml: service "web": members.match[0].type: unknown check type "wildcard" matches no check; leave type out to match every type`,
	} {
		require.Contains(t, all, want)
	}
	for _, ok := range []string{`check type "http"`, `check type "agent-http"`, `severity "critical"`, `level "down"`} {
		require.NotContains(t, all, "unknown "+ok)
	}
	require.Len(t, warns, 7, all)
}

func TestValidateKnownMatchTypesNoWarning(t *testing.T) {
	types := append(append([]string{}, KnownCheckTypes...), AgentCheckTypes...)
	y := okChannel + "alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n  - name: r2\n    match: { type: [" +
		strings.Join(types, ", ") + "], severity: [critical, warning, info], level: [warning, down] }\n    channels: [s1]\n" +
		"services:\n  - name: own\n    display: Own\n    members:\n      match:\n        - type: [internal]\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
	for _, w := range warns {
		require.NotContains(t, w, "unknown")
	}
}

func TestValidateWarnsInternalTypeWhereItNeverApplies(t *testing.T) {
	y := okChannel + "alert_rules:\n  - name: r1\n    match: {}\n    channels: [s1]\n" +
		"  - name: own\n    match: { type: [internal] }\n    channels: [s1]\n" +
		"defaults:\n  by_type:\n    internal: { fail_threshold: 3 }\n  overrides:\n    - match: { type: [internal] }\n      fail_threshold: 3\n"
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": y}))
	require.NoError(t, err)
	warns, err := Validate(cfg, ValidateOptions{})
	require.NoError(t, err)
	all := strings.Join(warns, "\n")
	require.Contains(t, all, `a.yaml: rule "own": match.type: type "internal" (uptight-config) is routed only by rules with an empty match; this rule never sends it`)
	require.Contains(t, all, `defaults: by_type.internal: type "internal" (uptight-config) takes no defaults; this entry applies to nothing`)
	require.Contains(t, all, `defaults: overrides[0].match.type: type "internal" (uptight-config) takes no defaults; this override applies to nothing`)
}

func TestValidateNtfy(t *testing.T) {
	rule := "alert_rules:\n  - name: r\n    channels: [n]\n"
	for _, tc := range []struct {
		name, fields string
		problems     []string // all the problems, in order; none when empty
		warning      string
	}{
		{name: "minimal", fields: "topic: uptight-alerts\n"},
		{name: "self-hosted with token", fields: "server: https://ntfy.example.com/\ntopic: alerts\ntoken: ${secret:ntfy_token}\n"},
		{name: "username and password", fields: "server: http://10.0.0.5:8080\ntopic: alerts\nusername: uptight\npassword: ${secret:ntfy_password}\n"},
		{name: "secret topic and server", fields: "server: ${secret:ntfy_url}\ntopic: ${secret:ntfy_topic}\n"},
		{name: "priority", fields: "topic: t\npriority: 5\n"},
		{name: "missing topic", fields: "server: https://ntfy.sh\n",
			problems: []string{`a.yaml: channel "n": topic is required`}},
		{name: "bad topic", fields: "topic: my alerts/prod\n",
			problems: []string{`a.yaml: channel "n": topic: topic must be 1 to 64 letters, digits, - or _`}},
		{name: "long topic", fields: "topic: " + strings.Repeat("a", 65) + "\n",
			problems: []string{`a.yaml: channel "n": topic: topic must be 1 to 64 letters, digits, - or _`}},
		{name: "server without scheme", fields: "server: ntfy.sh\ntopic: t\n",
			problems: []string{`a.yaml: channel "n": server: server must be an http or https URL such as https://ntfy.sh, without a query or user`}},
		{name: "server ftp", fields: "server: ftp://ntfy.example.com\ntopic: t\n",
			problems: []string{`a.yaml: channel "n": server: server must be an http or https URL such as https://ntfy.sh, without a query or user`}},
		{name: "server with query", fields: "server: https://ntfy.example.com/?auth=x\ntopic: t\n",
			problems: []string{`a.yaml: channel "n": server: server must be an http or https URL such as https://ntfy.sh, without a query or user`}},
		{name: "server with user", fields: "server: https://u:p@ntfy.example.com\ntopic: t\n",
			problems: []string{`a.yaml: channel "n": server: server must be an http or https URL such as https://ntfy.sh, without a query or user`}},
		{name: "malformed secret", fields: "topic: ${secret:}\n",
			problems: []string{`a.yaml: channel "n": topic: malformed secret reference, want ${secret:name}`}},
		{name: "token and username", fields: "topic: t\ntoken: ${secret:a}\nusername: u\npassword: ${secret:b}\n",
			problems: []string{`a.yaml: channel "n": token and username/password cannot both be set (use an access token, or a username and password)`}},
		{name: "username without password", fields: "topic: t\nusername: u\n",
			problems: []string{`a.yaml: channel "n": password is required with username`}},
		{name: "password without username", fields: "topic: t\npassword: ${secret:b}\n",
			problems: []string{`a.yaml: channel "n": username is required with password`}},
		{name: "priority too high", fields: "topic: t\npriority: 6\n",
			problems: []string{`a.yaml: channel "n": priority: priority must be between 1 (min) and 5 (urgent)`}},
		{name: "priority zero", fields: "topic: t\npriority: 0\n",
			problems: []string{`a.yaml: channel "n": priority: priority must be between 1 (min) and 5 (urgent)`}},
		{name: "literal token", fields: "topic: t\ntoken: tk_abc\n",
			warning: `a.yaml: channel "n": token: literal token; store it as a secret and write ${secret:name}`},
		{name: "literal password", fields: "topic: t\nusername: u\npassword: hunter2\n",
			warning: `a.yaml: channel "n": password: literal password; store it as a secret and write ${secret:name}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "channels:\n  - name: n\n    type: ntfy\n" + indent(tc.fields, "    ") + rule
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": yaml}))
			require.NoError(t, err)
			warns, err := Validate(cfg, ValidateOptions{})
			if len(tc.problems) == 0 {
				require.NoError(t, err)
			} else {
				var ve *ValidationError
				require.ErrorAs(t, err, &ve)
				require.Equal(t, tc.problems, ve.Problems)
			}
			if tc.warning != "" {
				require.Contains(t, warns, tc.warning)
			}
			for _, w := range warns {
				if tc.warning == "" {
					require.NotContains(t, w, "literal", w)
				}
			}
		})
	}
}

// indent prefixes every line of s with p.
func indent(s, p string) string {
	return p + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+p) + "\n"
}
