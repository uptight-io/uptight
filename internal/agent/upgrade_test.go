package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

const dpkgStatusInstalled = `Package: adduser
Status: install ok installed
Version: 3.137

Package: uptight-agent
Status: install ok installed
Priority: optional
Version: 0.8.0-0uptight1~24.04

Package: zlib1g
Status: install ok installed
Version: 1:1.3
`

// debHost lays out a deb install under one temp dir and returns its
// UpgradePaths; Executable returns the deb binary.
func debHost(t *testing.T) UpgradePaths {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "usr/bin/uptight-agent")
	require.NoError(t, os.MkdirAll(filepath.Dir(bin), 0o755))
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))
	for _, f := range []string{"dpkg.list", "upgrade.service"} {
		require.NoError(t, os.WriteFile(filepath.Join(root, f), []byte("x\n"), 0o644))
	}
	wants := filepath.Join(root, "paths.target.wants")
	require.NoError(t, os.MkdirAll(wants, 0o755))
	require.NoError(t, os.Symlink(filepath.Join(root, "upgrade.path"), filepath.Join(wants, "uptight-agent-upgrade.path")))
	status := filepath.Join(root, "dpkg-status")
	require.NoError(t, os.WriteFile(status, []byte(dpkgStatusInstalled), 0o644))
	return UpgradePaths{
		Dir:         filepath.Join(root, "var/lib/uptight-agent/upgrade"),
		Executable:  func() (string, error) { return bin, nil },
		DebBinary:   bin,
		DpkgList:    filepath.Join(root, "dpkg.list"),
		Unit:        filepath.Join(root, "upgrade.service"),
		PathEnabled: filepath.Join(wants, "uptight-agent-upgrade.path"),
		DpkgStatus:  status,
	}
}

const notDeb = "not installed from the deb (nix/docker/binary)"

func TestUpgradeSupported(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mod    func(t *testing.T, p *UpgradePaths)
		ok     bool
		reason string
	}{
		{"all present", func(*testing.T, *UpgradePaths) {}, true, ""},
		{"held", func(t *testing.T, p *UpgradePaths) {
			s := strings.Replace(dpkgStatusInstalled, "Package: uptight-agent\nStatus: install", "Package: uptight-agent\nStatus: hold", 1)
			require.NoError(t, os.WriteFile(p.DpkgStatus, []byte(s), 0o644))
		}, false, "apt-mark hold is set for uptight-agent"},
		{"another package held", func(t *testing.T, p *UpgradePaths) {
			s := strings.Replace(dpkgStatusInstalled, "Package: zlib1g\nStatus: install", "Package: zlib1g\nStatus: hold", 1)
			require.NoError(t, os.WriteFile(p.DpkgStatus, []byte(s), 0o644))
		}, true, ""},
		{"package before held", func(t *testing.T, p *UpgradePaths) {
			s := strings.Replace(dpkgStatusInstalled, "Package: adduser\nStatus: install", "Package: adduser\nStatus: hold", 1)
			require.NoError(t, os.WriteFile(p.DpkgStatus, []byte(s), 0o644))
		}, true, ""},
		{"no dpkg status", func(t *testing.T, p *UpgradePaths) { require.NoError(t, os.Remove(p.DpkgStatus)) }, true, ""},
		{"no dir", func(_ *testing.T, p *UpgradePaths) { p.Dir = "" }, false, notDeb},
		{"zero value", func(_ *testing.T, p *UpgradePaths) { *p = UpgradePaths{} }, false, notDeb},
		{"nix executable", func(_ *testing.T, p *UpgradePaths) {
			p.Executable = func() (string, error) { return "/nix/store/abc-uptight-agent/bin/uptight-agent", nil }
		}, false, notDeb},
		{"executable error", func(_ *testing.T, p *UpgradePaths) {
			p.Executable = func() (string, error) { return "", os.ErrNotExist }
		}, false, notDeb},
		{"no dpkg list", func(t *testing.T, p *UpgradePaths) { require.NoError(t, os.Remove(p.DpkgList)) }, false, notDeb},
		{"no unit", func(t *testing.T, p *UpgradePaths) { require.NoError(t, os.Remove(p.Unit)) }, false,
			"uptight-agent-upgrade.service is not installed"},
		{"path disabled", func(t *testing.T, p *UpgradePaths) { require.NoError(t, os.Remove(p.PathEnabled)) }, false,
			"uptight-agent-upgrade.path is disabled"},
		{"executable is a symlink to the deb binary", func(t *testing.T, p *UpgradePaths) {
			link := filepath.Join(t.TempDir(), "uptight-agent")
			require.NoError(t, os.Symlink(p.DebBinary, link))
			p.Executable = func() (string, error) { return link, nil }
		}, true, ""},
		{"running binary replaced by dpkg", func(_ *testing.T, p *UpgradePaths) {
			bin := p.DebBinary
			p.Executable = func() (string, error) { return bin + " (deleted)", nil }
		}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := debHost(t)
			tc.mod(t, &p)
			u := newUpgrader(true, p, "0.8.0", time.Now)
			ok, reason := u.supported()
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.reason, reason)
		})
	}

	t.Run("hold removed", func(t *testing.T) {
		p := debHost(t)
		u := newUpgrader(true, p, "0.8.0", time.Now)
		held := strings.Replace(dpkgStatusInstalled, "Package: uptight-agent\nStatus: install", "Package: uptight-agent\nStatus: hold", 1)
		require.NoError(t, os.WriteFile(p.DpkgStatus, []byte(held), 0o644))
		ok, reason := u.supported()
		require.False(t, ok)
		require.Equal(t, "apt-mark hold is set for uptight-agent", reason)
		ok, _ = u.supported() // cached
		require.False(t, ok)
		require.NoError(t, os.WriteFile(p.DpkgStatus, []byte(dpkgStatusInstalled), 0o644))
		ok, reason = u.supported()
		require.True(t, ok)
		require.Empty(t, reason)
	})
}

func readDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestUpgradeOrderWritesRequest(t *testing.T) {
	p := debHost(t)
	u := newUpgrader(true, p, "0.8.0", time.Now)
	require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}))
	raw, err := os.ReadFile(filepath.Join(p.Dir, "request"))
	require.NoError(t, err)
	require.Equal(t, "0.8.1\n", string(raw))
	fi, err := os.Stat(filepath.Join(p.Dir, "request"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	di, err := os.Stat(p.Dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), di.Mode().Perm())
	require.Equal(t, []string{"request"}, readDir(t, p.Dir))
}

func writeStatus(t *testing.T, dir string, o agentproto.UpgradeOutcome) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	raw, err := json.Marshal(o)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "status.json"), raw, 0o600))
}

func TestUpgradeOrderRefused(t *testing.T) {
	now := time.Date(2026, 11, 12, 14, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		auto    bool
		own     string
		version string
		mod     func(t *testing.T, p *UpgradePaths)
		want    bool
	}{
		{"auto off", false, "0.8.0", "0.8.1", nil, false},
		{"unsupported", true, "0.8.0", "0.8.1", func(_ *testing.T, p *UpgradePaths) {
			p.Executable = func() (string, error) { return "/usr/local/bin/uptight-agent", nil }
		}, false},
		{"two parts", true, "0.8.0", "0.8", nil, false},
		{"suffix", true, "0.8.0", "0.8.1-rc1", nil, false},
		{"leading zero", true, "0.8.0", "01.8.1", nil, false},
		{"path", true, "0.8.0", "../../etc/passwd", nil, false},
		{"newline", true, "0.8.0", "0.8.1\nrm -rf /", nil, false},
		{"empty", true, "0.8.0", "", nil, false},
		{"100 digits", true, "0.8.0", strings.Repeat("9", 100), nil, false},
		{"long part", true, "0.8.0", "0.8." + strings.Repeat("9", 10), nil, false},
		{"equal", true, "0.8.0", "0.8.0", nil, false},
		{"lower", true, "0.8.0", "0.7.9", nil, false},
		{"dev agent", true, "dev", "0.8.1", nil, false},
		{"failed 30m ago", true, "0.8.0", "0.8.1", func(t *testing.T, p *UpgradePaths) {
			writeStatus(t, p.Dir, agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", At: now.Add(-30 * time.Minute)})
		}, false},
		{"held 30m ago", true, "0.8.0", "0.8.1", func(t *testing.T, p *UpgradePaths) {
			writeStatus(t, p.Dir, agentproto.UpgradeOutcome{Version: "0.8.1", State: "held", At: now.Add(-30 * time.Minute)})
		}, false},
		{"failed 61m ago", true, "0.8.0", "0.8.1", func(t *testing.T, p *UpgradePaths) {
			writeStatus(t, p.Dir, agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", At: now.Add(-61 * time.Minute)})
		}, true},
		{"another version failed 30m ago", true, "0.8.0", "0.8.2", func(t *testing.T, p *UpgradePaths) {
			writeStatus(t, p.Dir, agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", At: now.Add(-30 * time.Minute)})
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := debHost(t)
			if tc.mod != nil {
				tc.mod(t, &p)
			}
			u := newUpgrader(tc.auto, p, tc.own, func() time.Time { return now })
			require.Equal(t, tc.want, u.order(agentproto.UpgradeOrder{Version: tc.version}))
			_, err := os.Stat(filepath.Join(p.Dir, "request"))
			require.Equal(t, tc.want, err == nil, "request file written: %v", err)
		})
	}

	t.Run("request already present", func(t *testing.T) {
		p := debHost(t)
		require.NoError(t, os.MkdirAll(p.Dir, 0o700))
		req := filepath.Join(p.Dir, "request")
		require.NoError(t, os.WriteFile(req, []byte("0.8.2\n"), 0o600))
		u := newUpgrader(true, p, "0.8.0", func() time.Time { return now })
		require.False(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}))
		raw, err := os.ReadFile(req)
		require.NoError(t, err)
		require.Equal(t, "0.8.2\n", string(raw))
	})

	t.Run("pending guard", func(t *testing.T) {
		p := debHost(t)
		clock := now
		u := newUpgrader(true, p, "0.8.0", func() time.Time { return clock })
		req := filepath.Join(p.Dir, "request")
		require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}))
		require.NoError(t, os.Remove(req)) // consumed by the script
		clock = now.Add(5 * time.Minute)
		require.False(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}), "still pending, no outcome yet")
		require.NoFileExists(t, req)
		clock = now.Add(21 * time.Minute)
		require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}), "the guard ended")
		require.FileExists(t, req)
	})

	t.Run("guard ends with an outcome, backoff takes over", func(t *testing.T) {
		p := debHost(t)
		t0 := now
		clock := t0
		u := newUpgrader(true, p, "0.8.0", func() time.Time { return clock })
		req := filepath.Join(p.Dir, "request")
		require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}))
		require.NoError(t, os.Remove(req))
		writeStatus(t, p.Dir, agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", At: t0.Add(time.Minute)})
		clock = t0.Add(5 * time.Minute)
		require.False(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}), "backoff")
		clock = t0.Add(62 * time.Minute)
		require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}), "the failure is 61m old")
	})

	t.Run("guard ends with an ok outcome", func(t *testing.T) {
		p := debHost(t)
		clock := now
		u := newUpgrader(true, p, "0.8.0", func() time.Time { return clock })
		req := filepath.Join(p.Dir, "request")
		require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}))
		require.NoError(t, os.Remove(req))
		writeStatus(t, p.Dir, agentproto.UpgradeOutcome{Version: "0.8.1", State: "ok", At: now.Add(time.Minute)})
		clock = now.Add(5 * time.Minute)
		require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.8.1"}), "an outcome for the request ends the guard")
	})
}

func TestUpgradeReportReadsStatus(t *testing.T) {
	at := time.Date(2026, 11, 12, 14, 3, 0, 0, time.UTC)
	t.Run("auto defaults to true", func(t *testing.T) {
		fx := newFixture(t, "http://127.0.0.1:1", "")
		fx.cfg.AllowInsecureHTTP = true
		require.Nil(t, fx.cfg.AutoUpgrade)
		a, err := New(fx.cfg, "0.8.0", fx.deps)
		require.NoError(t, err)
		rep := a.upg.report()
		require.True(t, rep.Auto)
		require.False(t, rep.Supported)
		require.Equal(t, notDeb, rep.Reason)
		require.Empty(t, rep.Method)
		auto, ok, method, reason := UpgradeSupport(fx.cfg, fx.deps)
		require.True(t, auto)
		require.False(t, ok)
		require.Empty(t, method)
		require.Equal(t, notDeb, reason)
		off := false
		fx.cfg.AutoUpgrade = &off
		auto, _, _, _ = UpgradeSupport(fx.cfg, fx.deps)
		require.False(t, auto)
	})

	t.Run("UpgradeSupport never creates the dir", func(t *testing.T) {
		p := debHost(t)
		auto, ok, method, reason := UpgradeSupport(&Config{}, Deps{Upgrade: p})
		require.True(t, auto)
		require.True(t, ok)
		require.Equal(t, agentproto.UpgradeMethodApt, method)
		require.Empty(t, reason)
		require.NoDirExists(t, p.Dir)
	})

	t.Run("supported follows supported()", func(t *testing.T) {
		p := debHost(t)
		u := newUpgrader(false, p, "0.8.0", time.Now)
		rep := u.report()
		require.Equal(t, &agentproto.UpgradeReport{Auto: false, Supported: true, Method: "apt"}, rep)
		require.NoError(t, os.Remove(p.PathEnabled))
		rep = u.report()
		require.False(t, rep.Supported)
		require.Equal(t, "uptight-agent-upgrade.path is disabled", rep.Reason)
	})

	write := func(t *testing.T, p UpgradePaths, raw string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(p.Dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(p.Dir, "status.json"), []byte(raw), 0o600))
	}
	long := strings.Repeat("a", 3000) + strings.Repeat("b", 2000)
	for _, tc := range []struct {
		name string
		raw  string // "" means no file
		want *agentproto.UpgradeOutcome
	}{
		{"no file", "", nil},
		{"valid", `{"version":"0.8.1","state":"failed","error":"E: boom","at":"2026-11-12T14:03:00Z"}`,
			&agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E: boom", At: at}},
		{"ok without error", `{"version":"0.8.1","state":"ok","error":"","at":"2026-11-12T14:03:00Z"}`,
			&agentproto.UpgradeOutcome{Version: "0.8.1", State: "ok", At: at}},
		{"long error keeps the tail", `{"version":"0.8.1","state":"failed","error":"` + long + `","at":"2026-11-12T14:03:00Z"}`,
			&agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: long[len(long)-2048:], At: at}},
		{"unknown state", `{"version":"0.8.1","state":"pwned","error":"","at":"2026-11-12T14:03:00Z"}`, nil},
		{"bad version", `{"version":"x","state":"ok","error":"","at":"2026-11-12T14:03:00Z"}`, nil},
		{"bad json", `{"version":"0.8.1",`, nil},
		{"unknown field", `{"version":"0.8.1","state":"ok","at":"2026-11-12T14:03:00Z","cmd":"rm"}`, nil},
		{"trailing data", `{"version":"0.8.1","state":"ok","at":"2026-11-12T14:03:00Z"} {}`, nil},
		{"too large", `{"version":"0.8.1","state":"ok","error":"` + strings.Repeat("x", 20<<10) + `","at":"2026-11-12T14:03:00Z"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := debHost(t)
			if tc.raw != "" {
				write(t, p, tc.raw)
			}
			u := newUpgrader(true, p, "0.8.0", time.Now)
			require.Equal(t, tc.want, u.report().Last)
		})
	}

	t.Run("error is cleaned", func(t *testing.T) {
		p := debHost(t)
		write(t, p, "{\"version\":\"0.8.1\",\"state\":\"failed\",\"error\":\"a\\u0000b\xff\xfec\\u001bd\\te\\nf\",\"at\":\"2026-11-12T14:03:00Z\"}")
		u := newUpgrader(true, p, "0.8.0", time.Now)
		last := u.report().Last
		require.NotNil(t, last)
		require.True(t, utf8.ValidString(last.Error))
		require.NotContains(t, last.Error, "\x00")
		require.NotContains(t, last.Error, "\x1b")
		require.Contains(t, last.Error, "�")
		require.True(t, strings.HasPrefix(last.Error, "a�b"))
		require.True(t, strings.HasSuffix(last.Error, "d\te\nf"))
	})

	t.Run("tail cut keeps valid UTF-8", func(t *testing.T) {
		p := debHost(t)
		write(t, p, `{"version":"0.8.1","state":"failed","error":"`+strings.Repeat("é", 2000)+`","at":"2026-11-12T14:03:00Z"}`)
		u := newUpgrader(true, p, "0.8.0", time.Now)
		last := u.report().Last
		require.NotNil(t, last)
		require.True(t, utf8.ValidString(last.Error))
		require.LessOrEqual(t, len(last.Error), 2048)
		require.Greater(t, len(last.Error), 2040)
	})
}
