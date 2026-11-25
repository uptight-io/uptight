package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/debversion"
)

const remDpkgStatus = `Package: openssl
Status: install ok installed
Version: 3.0.13-0ubuntu3.1

Package: libssl3t64
Status: install ok installed
Architecture: amd64
Version: 3.0.13-0ubuntu3.1

Package: libssl3t64
Status: install ok installed
Architecture: i386
Version: 3.0.13-0ubuntu3.0

Package: linux-image-generic
Status: install ok installed
Version: 6.8.0.31.31

Package: postgresql-16
Status: install ok installed
Version: 16.2-1

Package: uptight-agent
Status: install ok installed
Version: 0.10.0-1

Package: gone
Status: deinstall ok config-files
Version: 1.0
`

// remHost lays out a deb install with the remediation units under one
// temp dir and returns its RemediationPaths.
func remHost(t *testing.T) RemediationPaths {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "usr/bin/uptight-agent")
	require.NoError(t, os.MkdirAll(filepath.Dir(bin), 0o755))
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))
	for _, f := range []string{"dpkg.list", "remediate.service"} {
		require.NoError(t, os.WriteFile(filepath.Join(root, f), []byte("x\n"), 0o644))
	}
	wants := filepath.Join(root, "paths.target.wants")
	require.NoError(t, os.MkdirAll(wants, 0o755))
	require.NoError(t, os.Symlink(filepath.Join(root, "remediate.path"), filepath.Join(wants, "uptight-agent-remediate.path")))
	status := filepath.Join(root, "dpkg-status")
	require.NoError(t, os.WriteFile(status, []byte(remDpkgStatus), 0o644))
	return RemediationPaths{
		Dir:            filepath.Join(root, "var/lib/uptight-agent/remediate"),
		Executable:     func() (string, error) { return bin, nil },
		DebBinary:      bin,
		DpkgList:       filepath.Join(root, "dpkg.list"),
		Unit:           filepath.Join(root, "remediate.service"),
		PathEnabled:    filepath.Join(wants, "uptight-agent-remediate.path"),
		DpkgStatus:     status,
		RebootRequired: filepath.Join(root, "run/reboot-required"),
	}
}

func TestRemediationConfigValidate(t *testing.T) {
	require.NoError(t, RemediationConfig{}.validate())
	require.NoError(t, RemediationConfig{Enabled: true, Packages: []string{"openssl", "lib*", "a?c", "[ab]x"}, Deny: []string{"postgresql*"}}.validate())
	require.ErrorContains(t, RemediationConfig{Packages: []string{"[x"}}.validate(), `remediation.packages: invalid glob "[x"`)
	require.ErrorContains(t, RemediationConfig{Deny: []string{""}}.validate(), "remediation.deny: empty")
}

func TestRemediationConfigInAgentYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	base := "central_url: https://c.example.com\nenrollment_token: t\nstate_dir: " + dir + "\n"
	require.NoError(t, os.WriteFile(p, []byte(base), 0o600))
	cfg, err := LoadConfig(p)
	require.NoError(t, err)
	require.Equal(t, RemediationConfig{}, cfg.Remediation, "off by default")

	require.NoError(t, os.WriteFile(p, []byte(base+"remediation:\n  enabled: true\n  packages: [openssl]\n  deny: [\"postgresql*\"]\n  allow_kernel: true\n"), 0o600))
	cfg, err = LoadConfig(p)
	require.NoError(t, err)
	require.Equal(t, RemediationConfig{Enabled: true, Packages: []string{"openssl"}, Deny: []string{"postgresql*"}, AllowKernel: true}, cfg.Remediation)

	require.NoError(t, os.WriteFile(p, []byte(base+"remediation:\n  enabled: true\n  reboot: true\n"), 0o600))
	_, err = LoadConfig(p)
	require.Error(t, err, "unknown keys are errors")
	require.NoError(t, os.WriteFile(p, []byte(base+"remediation:\n  packages: [\"[\"]\n"), 0o600))
	_, err = LoadConfig(p)
	require.ErrorContains(t, err, "invalid glob")
}

func TestPackageRefusal(t *testing.T) {
	c := RemediationConfig{Enabled: true, Packages: []string{"openssl", "libssl*"}, Deny: []string{"libssl-dev"}}
	require.Empty(t, c.packageRefusal("openssl", false))
	require.Empty(t, c.packageRefusal("libssl3t64", false))
	require.Contains(t, c.packageRefusal("libssl-dev", false), "remediation.deny")
	require.Contains(t, c.packageRefusal("curl", false), "not in remediation.packages")
	require.Empty(t, c.packageRefusal("curl", true), "the allow-list does not apply to dependencies")
	require.Contains(t, c.packageRefusal("libssl-dev", true), "remediation.deny", "deny applies to dependencies")
	require.Contains(t, c.packageRefusal("linux-image-generic", true), "allow_kernel")
	require.Contains(t, c.packageRefusal("uptight-agent", true), "auto_upgrade")
	require.Contains(t, c.packageRefusal("Bad;name", false), "not a valid")
	c = RemediationConfig{Enabled: true, AllowKernel: true}
	require.Empty(t, c.packageRefusal("linux-image-generic", false))
	require.Empty(t, c.packageRefusal("linux-libc-dev", false))
	require.Empty(t, RemediationConfig{}.packageRefusal("linux-libc-dev", false), "not a kernel package")
}

func TestRemediationSupported(t *testing.T) {
	ok, reason := remediationSupported(remHost(t))
	require.True(t, ok, reason)
	for _, tc := range []struct {
		name   string
		mod    func(p *RemediationPaths)
		reason string
	}{
		{"no unit", func(p *RemediationPaths) { require.NoError(t, os.Remove(p.Unit)) }, reasonRemNoUnit},
		{"path disabled", func(p *RemediationPaths) { require.NoError(t, os.Remove(p.PathEnabled)) }, reasonRemPathOff},
		{"not the deb binary", func(p *RemediationPaths) {
			p.Executable = func() (string, error) { return "/nix/store/x/bin/uptight-agent", nil }
		}, reasonNotDeb},
		{"no dpkg", func(p *RemediationPaths) { require.NoError(t, os.Remove(p.DpkgStatus)) }, reasonRemNoDpkg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := remHost(t)
			tc.mod(&p)
			ok, reason := remediationSupported(p)
			require.False(t, ok)
			require.Equal(t, tc.reason, reason)
		})
	}
	ok, reason = remediationSupported(RemediationPaths{})
	require.False(t, ok)
	require.NotEmpty(t, reason)
}

func order(id string, pkgs ...string) agentproto.RemediationOrder {
	o := agentproto.RemediationOrder{ID: id}
	for i := 0; i+1 < len(pkgs); i += 2 {
		o.Packages = append(o.Packages, agentproto.RemediationPackage{Name: pkgs[i], Version: pkgs[i+1]})
	}
	return o
}

func TestRemediatorOrder(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	on := RemediationConfig{Enabled: true}

	t.Run("off refuses with a result", func(t *testing.T) {
		p := remHost(t)
		r := newRemediator(RemediationConfig{}, p, clock)
		require.False(t, r.order(order("7", "openssl", "3.0.13-0ubuntu3.2")))
		rep := r.report()
		require.False(t, rep.Enabled)
		require.True(t, rep.Supported)
		require.Len(t, rep.Results, 1)
		res := rep.Results[0]
		require.Equal(t, "7", res.ID)
		require.Equal(t, agentproto.RemediationRefused, res.State)
		require.Contains(t, res.Reason, "remediation.enabled: true")
		require.Equal(t, agentproto.PkgRefused, res.Packages[0].State)
		require.NoDirExists(t, p.Dir, "a host with remediation off writes nothing")
		r.ack([]string{"7"})
		require.Empty(t, r.report().Results, "the in-memory refusal is forgotten once recorded")
		require.False(t, r.order(order("7", "openssl", "3.0.13-0ubuntu3.2")), "and not refused again")
		require.Empty(t, r.report().Results)
	})

	t.Run("off: a flood of orders stays in bounded memory", func(t *testing.T) {
		p := remHost(t)
		r := newRemediator(RemediationConfig{}, p, clock)
		pkgs := []string{}
		for i := range agentproto.MaxRemediationPackages {
			pkgs = append(pkgs, fmt.Sprintf("pkg%d", i), "1.0")
		}
		for i := range 500 {
			require.False(t, r.order(order(fmt.Sprintf("o%d", i), pkgs...)))
		}
		require.NoDirExists(t, p.Dir)
		require.Len(t, r.memResults, agentproto.MaxRemediationResults)
		require.LessOrEqual(t, len(r.handled), remMaxHandled)
		rep := r.report()
		require.Len(t, rep.Results, agentproto.MaxRemediationResults)
		require.Equal(t, "o480", rep.Results[0].ID, "the newest refusals are kept")
	})

	t.Run("waits remMinInterval between two requests", func(t *testing.T) {
		at := now
		p := remHost(t)
		r := newRemediator(on, p, func() time.Time { return at })
		require.True(t, r.order(order("1", "openssl", "3.1")))
		require.NoError(t, os.Remove(filepath.Join(p.Dir, remRequestFile)))
		require.NoError(t, writeRemResult(p.Dir, agentproto.RemediationResult{ID: "1", State: agentproto.RemediationFailed,
			Packages: []agentproto.RemediationPackageResult{}, At: at}))
		at = at.Add(time.Minute)
		require.False(t, r.order(order("2", "openssl", "3.1")), "too soon: waits")
		require.NoFileExists(t, filepath.Join(p.Dir, remRequestFile))
		require.Len(t, r.report().Results, 1, "no refusal: the order is not handled yet")
		at = at.Add(remMinInterval)
		require.True(t, r.order(order("2", "openssl", "3.1")), "resent later, it goes")
	})

	t.Run("no new request while results wait for central", func(t *testing.T) {
		p := remHost(t)
		r := newRemediator(on, p, clock)
		for i := range agentproto.MaxRemediationResults + 5 {
			require.NoError(t, writeRemResult(p.Dir, agentproto.RemediationResult{ID: fmt.Sprintf("r%d", i),
				State: agentproto.RemediationFailed, Packages: []agentproto.RemediationPackageResult{}, At: now}))
		}
		require.False(t, r.order(order("new", "openssl", "3.1")))
		require.NoFileExists(t, filepath.Join(p.Dir, remRequestFile))
		require.NoFileExists(t, filepath.Join(p.Dir, remResultsDir, "new.json"), "kept in memory, not on disk")
		rep := r.report()
		require.Len(t, rep.Results, agentproto.MaxRemediationResults, "at most this many, files first")
		require.Len(t, r.memResults, 1)
		require.Contains(t, r.memResults[0].Reason, "wait for central")
	})

	t.Run("writes the request", func(t *testing.T) {
		p := remHost(t)
		r := newRemediator(on, p, clock)
		o := order("8", "openssl", "3.0.13-0ubuntu3.2", "libssl3t64", "3.0.13-0ubuntu3.2")
		require.True(t, r.order(o))
		got, err := readRemRequest(filepath.Join(p.Dir, remRequestFile))
		require.NoError(t, err)
		require.Equal(t, o, got)
		fi, err := os.Stat(filepath.Join(p.Dir, remRequestFile))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
		di, err := os.Stat(p.Dir)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), di.Mode().Perm())
		require.Equal(t, "8", r.report().Running)

		require.False(t, r.order(o), "a resent order is ignored")
		require.False(t, r.order(order("9", "openssl", "3.0.13-0ubuntu3.2")), "one at a time")
		require.Empty(t, r.report().Results)

		// The helper takes it: running, then the result.
		require.NoError(t, os.Remove(filepath.Join(p.Dir, remRequestFile)))
		require.NoError(t, os.WriteFile(filepath.Join(p.Dir, remRunningFile), []byte("8\n"), 0o600))
		require.Equal(t, "8", r.report().Running)
		require.NoError(t, os.Remove(filepath.Join(p.Dir, remRunningFile)))
		require.NoError(t, writeRemResult(p.Dir, agentproto.RemediationResult{ID: "8", State: agentproto.RemediationSucceeded,
			Packages: []agentproto.RemediationPackageResult{{Name: "openssl", Target: "3.0.13-0ubuntu3.2", From: "3.0.13-0ubuntu3.1",
				To: "3.0.13-0ubuntu3.4", State: agentproto.PkgUpgraded}}, RebootRequired: true, At: now}))
		kicked := 0
		r.onResult = func() { kicked++ }
		rep := r.report()
		require.Empty(t, rep.Running)
		require.Len(t, rep.Results, 1)
		require.True(t, rep.Results[0].RebootRequired)
		require.Equal(t, 1, kicked, "a new result reads the packages again")
		r.report()
		require.Equal(t, 1, kicked, "once")

		r.ack([]string{"8", "../x", "nope"})
		require.Empty(t, r.report().Results)
		require.False(t, r.order(order("9", "openssl", "3.0.13-0ubuntu3.2")), "not within remMinInterval")
		now = now.Add(remMinInterval)
		require.True(t, r.order(order("9", "openssl", "3.0.13-0ubuntu3.2")), "the next order goes")
	})

	t.Run("refuses by list and dpkg", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			cfg   RemediationConfig
			o     agentproto.RemediationOrder
			pkg   string
			why   string
			state string
		}{
			{"not installed", on, order("1", "curl", "8.0-1"), "curl", "not installed", agentproto.PkgRefused},
			{"config-files only", on, order("1", "gone", "2.0"), "gone", "not installed", agentproto.PkgRefused},
			{"deny", RemediationConfig{Enabled: true, Deny: []string{"postgresql*"}}, order("1", "postgresql-16", "16.3-1"), "postgresql-16", "remediation.deny", agentproto.PkgRefused},
			{"allow-list", RemediationConfig{Enabled: true, Packages: []string{"libssl*"}}, order("1", "openssl", "3.1"), "openssl", "remediation.packages", agentproto.PkgRefused},
			{"kernel", on, order("1", "linux-image-generic", "6.8.0.45.45"), "linux-image-generic", "allow_kernel", agentproto.PkgRefused},
			{"own package", on, order("1", "uptight-agent", "0.11.0-1"), "uptight-agent", "auto_upgrade", agentproto.PkgRefused},
			{"bad version", on, order("1", "openssl", "3.0;reboot"), "openssl", "invalid order", agentproto.PkgRefused},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := remHost(t)
				r := newRemediator(tc.cfg, p, clock)
				require.False(t, r.order(tc.o))
				res := r.report().Results
				require.Len(t, res, 1)
				require.Equal(t, agentproto.RemediationRefused, res[0].State)
				i := slices.IndexFunc(res[0].Packages, func(x agentproto.RemediationPackageResult) bool { return x.Name == tc.pkg })
				require.GreaterOrEqual(t, i, 0)
				require.Equal(t, tc.state, res[0].Packages[i].State)
				require.Contains(t, res[0].Packages[i].Reason, tc.why)
			})
		}
	})

	t.Run("one refused refuses all", func(t *testing.T) {
		p := remHost(t)
		r := newRemediator(on, p, clock)
		require.False(t, r.order(order("1", "openssl", "3.1", "curl", "8.0")))
		res := r.report().Results[0]
		require.Equal(t, "1 of 2 packages refused by this host", res.Reason)
		require.Equal(t, "3.0.13-0ubuntu3.1", res.Packages[0].From)
		require.Contains(t, res.Packages[0].Reason, "not attempted")
	})

	t.Run("allow_kernel", func(t *testing.T) {
		r := newRemediator(RemediationConfig{Enabled: true, AllowKernel: true}, remHost(t), clock)
		require.True(t, r.order(order("1", "linux-image-generic", "6.8.0.45.45")))
		require.True(t, r.report().AllowKernel)
	})

	t.Run("unsupported writes nothing", func(t *testing.T) {
		r := newRemediator(on, RemediationPaths{}, clock)
		require.False(t, r.order(order("1", "openssl", "3.1")))
		rep := r.report()
		require.True(t, rep.Enabled)
		require.False(t, rep.Supported)
		require.NotEmpty(t, rep.Reason)
		require.Len(t, rep.Results, 1, "the refusal is reported from memory")
		require.Equal(t, agentproto.RemediationRefused, rep.Results[0].State)
		r.ack([]string{"1"})
		require.Empty(t, r.report().Results)

		// A Linux host that is not a deb install: nothing on disk either.
		p := remHost(t)
		require.NoError(t, os.Remove(p.Unit))
		r = newRemediator(on, p, clock)
		require.False(t, r.order(order("2", "openssl", "3.1")))
		require.NoDirExists(t, p.Dir)
		require.Len(t, r.report().Results, 1)
	})

	t.Run("malformed package: the refusal still reaches central", func(t *testing.T) {
		r := newRemediator(on, remHost(t), clock)
		require.False(t, r.order(order("3", "openssl", "3.1", "Bad;Name", "1")))
		res := r.report().Results
		require.Len(t, res, 1, "the result is readable")
		require.Contains(t, res[0].Reason, "invalid package name")
		require.Len(t, res[0].Packages, 1)
	})

	t.Run("invalid id", func(t *testing.T) {
		p := remHost(t)
		r := newRemediator(on, p, clock)
		require.False(t, r.order(order("../../etc", "openssl", "3.1")))
		require.Empty(t, r.report().Results)
	})
}

func TestRemediatorExpires(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	p := remHost(t)
	r := newRemediator(RemediationConfig{Enabled: true}, p, func() time.Time { return now })
	require.True(t, r.order(order("5", "openssl", "3.1")))
	old := now.Add(-remRequestStale - time.Minute)
	require.NoError(t, os.Chtimes(filepath.Join(p.Dir, remRequestFile), old, old))
	rep := r.report()
	require.Empty(t, rep.Running)
	require.Len(t, rep.Results, 1)
	require.Equal(t, agentproto.RemediationFailed, rep.Results[0].State)
	require.Contains(t, rep.Results[0].Reason, "uptight-agent-remediate.path")

	require.NoError(t, os.WriteFile(filepath.Join(p.Dir, remRunningFile), []byte("6\n"), 0o600))
	old = now.Add(-remRunningStale - time.Minute)
	require.NoError(t, os.Chtimes(filepath.Join(p.Dir, remRunningFile), old, old))
	rep = r.report()
	require.Len(t, rep.Results, 2)
	require.Equal(t, "6", rep.Results[1].ID)
	require.Contains(t, rep.Results[1].Reason, "did not finish")
}

func TestRemediatorBadResults(t *testing.T) {
	p := remHost(t)
	r := newRemediator(RemediationConfig{Enabled: true}, p, time.Now)
	rd := filepath.Join(p.Dir, remResultsDir)
	require.NoError(t, os.MkdirAll(rd, 0o700))
	for name, body := range map[string]string{
		"a.json": `{"id":"b","state":"succeeded","packages":[],"reboot_required":false,"at":"2026-01-01T00:00:00Z"}`,
		"c.json": `{"id":"c","state":"exploded","packages":[],"reboot_required":false,"at":"2026-01-01T00:00:00Z"}`,
		"d.json": `{"id":"d","state":"failed","packages":[{"name":"x;y","target":"1","state":"failed"}],"reboot_required":false,"at":"2026-01-01T00:00:00Z"}`,
		"e.json": `{"id":"e","state":"failed","extra":1,"packages":[],"reboot_required":false,"at":"2026-01-01T00:00:00Z"}`,
		"f.json": `{"id":"f","state":"failed","reason":"x\u0007y","packages":[{"name":"openssl","target":"1","to":"$(id)","state":"failed"}],"reboot_required":false,"at":"2026-01-01T00:00:00Z"}`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(rd, name), []byte(body), 0o600))
	}
	res := r.report().Results
	require.Len(t, res, 1)
	require.Equal(t, "f", res[0].ID)
	require.Equal(t, "x\ufffdy", res[0].Reason, "control characters are replaced")
	require.Empty(t, res[0].Packages[0].To, "an invalid version is blanked")
	entries, _ := os.ReadDir(rd)
	require.Len(t, entries, 1, "unreadable results are removed")
}

// fakeApt answers the helper's commands like a Debian host would.
type fakeApt struct {
	installed  map[string]string // name -> version ("ii")
	held       []string
	candidates map[string]string // name -> apt-cache policy candidate
	extraSim   []string          // more apt-get -s output lines
	simRC      int
	installRC  int
	installOut string
	noInstall  bool // the install exits installRC but changes nothing
	updateRC   int
	updateOut  string
	calls      []string
}

func (f *fakeApt) run(_ context.Context, env []string, name string, args ...string) ([]byte, int, error) {
	f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	switch name {
	case "dpkg-query":
		v, ok := f.installed[args[len(args)-1]]
		if !ok {
			return []byte("dpkg-query: no packages found matching x\n"), 1, nil
		}
		if slices.Contains(f.held, args[len(args)-1]) {
			return []byte("hi |" + v + "\n"), 0, nil // a held package: selection h
		}
		return []byte("ii |" + v + "\nrc |0.1\n"), 0, nil
	case "apt-mark":
		return []byte(strings.Join(f.held, "\n")), 0, nil
	case "apt-cache":
		c, ok := f.candidates[args[1]]
		if !ok {
			c = "(none)"
		}
		return []byte(fmt.Sprintf("%s:\n  Installed: %s\n  Candidate: %s\n", args[1], f.installed[args[1]], c)), 0, nil
	case "dpkg":
		c := debversion.Compare(args[1], args[3])
		ok := map[string]bool{"gt": c > 0, "ge": c >= 0, "lt": c < 0, "le": c <= 0, "eq": c == 0}[args[2]]
		if ok {
			return nil, 0, nil
		}
		return nil, 1, nil
	case "apt-get":
		switch {
		case args[0] == "update":
			if f.updateRC != 0 {
				return []byte(f.updateOut), f.updateRC, nil
			}
			return []byte("Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n"), 0, nil
		case args[0] == "-s":
			var out []string
			for _, a := range args {
				if n, v, ok := strings.Cut(a, "="); ok && !strings.HasPrefix(a, "-") && !strings.Contains(n, ":") {
					out = append(out, fmt.Sprintf("Inst %s [%s] (%s Ubuntu:24.04/noble-updates [amd64])", n, f.installed[n], v))
				}
			}
			return []byte(strings.Join(append(out, f.extraSim...), "\n") + "\n"), f.simRC, nil
		case args[0] == "-y":
			if !slices.Contains(env, "NEEDRESTART_SUSPEND=1") || !slices.Contains(env, "DEBIAN_FRONTEND=noninteractive") {
				return nil, 99, nil
			}
			if f.installRC == 0 && !f.noInstall {
				for _, a := range args {
					if n, v, ok := strings.Cut(a, "="); ok && !strings.HasPrefix(a, "-") && !strings.Contains(n, ":") {
						f.installed[n] = v
					}
				}
			}
			return []byte(f.installOut), f.installRC, nil
		}
	}
	return nil, 127, nil
}

// runHelper writes agent.yaml and the request, runs the helper with f and
// returns the result file.
func runHelper(t *testing.T, yaml string, o agentproto.RemediationOrder, f *fakeApt, reboot bool) (agentproto.RemediationResult, RemediationPaths) {
	t.Helper()
	p := remHost(t)
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("central_url: https://c.example.com\nenrollment_token: t\nstate_dir: "+t.TempDir()+"\n"+yaml), 0o600))
	require.NoError(t, writeRemRequest(p.Dir, o))
	if reboot {
		require.NoError(t, os.MkdirAll(filepath.Dir(p.RebootRequired), 0o755))
		require.NoError(t, os.WriteFile(p.RebootRequired, []byte("*** System restart required ***\n"), 0o644))
	}
	h := &remApply{paths: p, cfgPath: cfg, run: f.run, now: time.Now}
	require.Equal(t, 0, h.apply())
	require.NoFileExists(t, filepath.Join(p.Dir, remRequestFile))
	require.NoFileExists(t, filepath.Join(p.Dir, remRunningFile))
	res, err := readRemResult(filepath.Join(p.Dir, remResultsDir, o.ID+".json"))
	require.NoError(t, err)
	return res, p
}

func pkgState(res agentproto.RemediationResult, name string) agentproto.RemediationPackageResult {
	for _, p := range res.Packages {
		if p.Name == name {
			return p
		}
	}
	return agentproto.RemediationPackageResult{}
}

func installCalls(f *fakeApt) []string {
	return slices.DeleteFunc(slices.Clone(f.calls), func(c string) bool { return !strings.HasPrefix(c, "apt-get -y") })
}

func TestRemediateApply(t *testing.T) {
	const on = "remediation:\n  enabled: true\n"
	newApt := func() *fakeApt {
		return &fakeApt{
			installed:  map[string]string{"openssl": "3.0.13-0ubuntu3.1", "libssl3t64": "3.0.13-0ubuntu3.1", "curl": "8.5.0-2ubuntu10.1", "linux-image-generic": "6.8.0.31.31"},
			candidates: map[string]string{"openssl": "3.0.13-0ubuntu3.4", "libssl3t64": "3.0.13-0ubuntu3.4", "curl": "8.5.0-2ubuntu10.1", "linux-image-generic": "6.8.0.45.45"},
		}
	}

	t.Run("upgrades to the candidate", func(t *testing.T) {
		f := newApt()
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2", "libssl3t64", "3.0.13-0ubuntu3.2"), f, true)
		require.Equal(t, agentproto.RemediationSucceeded, res.State, res.Reason+res.Output)
		require.Equal(t, agentproto.RemediationPackageResult{Name: "openssl", Target: "3.0.13-0ubuntu3.2", From: "3.0.13-0ubuntu3.1",
			To: "3.0.13-0ubuntu3.4", State: agentproto.PkgUpgraded}, pkgState(res, "openssl"))
		require.True(t, res.RebootRequired)
		calls := installCalls(f)
		require.Len(t, calls, 1)
		require.Equal(t, "apt-get -y install -q --only-upgrade --no-remove --no-install-recommends "+
			"-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=240 "+
			"openssl=3.0.13-0ubuntu3.4 libssl3t64=3.0.13-0ubuntu3.4", calls[0])
		require.Contains(t, f.calls, "apt-get update -q -o DPkg::Lock::Timeout=120")
		require.Contains(t, res.Output, "$ apt-get update")
	})

	t.Run("no reboot file", func(t *testing.T) {
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), newApt(), false)
		require.Equal(t, agentproto.RemediationSucceeded, res.State)
		require.False(t, res.RebootRequired)
	})

	t.Run("already fixed: no downgrade, nothing installed", func(t *testing.T) {
		f := newApt()
		res, _ := runHelper(t, on, order("1", "curl", "8.5.0-2ubuntu10.0"), f, false)
		require.Equal(t, agentproto.RemediationSucceeded, res.State)
		require.Equal(t, agentproto.PkgUpToDate, pkgState(res, "curl").State)
		require.Empty(t, installCalls(f))
		require.NotContains(t, f.calls, "apt-get update -q -o DPkg::Lock::Timeout=120", "nothing to do: no update")
	})

	t.Run("candidate older than installed is never installed", func(t *testing.T) {
		f := newApt()
		f.candidates["openssl"] = "3.0.13-0ubuntu3.0" // a pin to an older version
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationFailed, res.State)
		require.Equal(t, agentproto.PkgNotAvailable, pkgState(res, "openssl").State)
		require.Contains(t, pkgState(res, "openssl").Reason, "never downgraded")
		require.Empty(t, installCalls(f))
	})

	t.Run("candidate below the target", func(t *testing.T) {
		f := newApt()
		f.candidates["openssl"] = "3.0.13-0ubuntu3.1a"
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.PkgNotAvailable, pkgState(res, "openssl").State)
		require.Contains(t, pkgState(res, "openssl").Reason, "below the target")
		require.NotContains(t, pkgState(res, "openssl").Reason, "stale")
		require.False(t, res.Retryable, "the lists are fresh: a verdict on the host's sources")
		require.Empty(t, installCalls(f))
	})

	t.Run("candidate below the target with stale lists", func(t *testing.T) {
		for name, tc := range map[string]struct {
			rc   int
			out  string
			want string
		}{
			"locked":      {100, "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 812 (apt-get)\n", "apt is locked"},
			"mirror down": {100, "E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/noble/InRelease\n", "apt-get update failed (exit 100)"},
		} {
			t.Run(name, func(t *testing.T) {
				f := newApt()
				f.updateRC, f.updateOut = tc.rc, tc.out
				f.candidates["openssl"] = "3.0.13-0ubuntu3.1a"
				res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
				require.Equal(t, agentproto.RemediationFailed, res.State)
				require.Equal(t, agentproto.PkgNotAvailable, pkgState(res, "openssl").State)
				require.Contains(t, pkgState(res, "openssl").Reason, tc.want)
				require.Contains(t, pkgState(res, "openssl").Reason, "may be stale")
				require.Contains(t, res.Reason, "worth retrying")
				require.True(t, res.Retryable)
				require.Empty(t, installCalls(f))
			})
		}
	})

	t.Run("stale lists but the candidate is enough: installed", func(t *testing.T) {
		f := newApt()
		f.updateRC, f.updateOut = 100, "E: Failed to fetch x\n"
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationSucceeded, res.State, res.Reason)
		require.False(t, res.Retryable)
	})

	t.Run("no candidate", func(t *testing.T) {
		f := newApt()
		delete(f.candidates, "openssl")
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.PkgNotAvailable, pkgState(res, "openssl").State)
	})

	t.Run("held", func(t *testing.T) {
		f := newApt()
		f.held = []string{"openssl", "zlib1g:amd64"}
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2", "libssl3t64", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationFailed, res.State)
		require.Equal(t, agentproto.PkgHeld, pkgState(res, "openssl").State)
		require.Equal(t, "3.0.13-0ubuntu3.1", f.installed["openssl"], "a held package is not touched")
		require.Equal(t, agentproto.PkgUpgraded, pkgState(res, "libssl3t64").State)
		require.Len(t, installCalls(f), 1)
		require.NotContains(t, installCalls(f)[0], "openssl=")
	})

	t.Run("not installed refuses", func(t *testing.T) {
		f := newApt()
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2", "nginx", "1.24.0-2ubuntu7.1"), f, false)
		require.Equal(t, agentproto.RemediationRefused, res.State)
		require.Equal(t, "not installed", pkgState(res, "nginx").Reason)
		require.Empty(t, installCalls(f))
		require.NotContains(t, f.calls, "apt-get update -q -o DPkg::Lock::Timeout=120")
	})

	t.Run("agent.yaml off refuses", func(t *testing.T) {
		f := newApt()
		res, _ := runHelper(t, "", order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationRefused, res.State)
		require.Contains(t, res.Reason, "remediation.enabled")
		require.Empty(t, f.calls, "nothing runs")
	})

	t.Run("lists checked again", func(t *testing.T) {
		f := newApt()
		res, _ := runHelper(t, on+"  deny: [\"libssl*\"]\n", order("1", "openssl", "3.0.13-0ubuntu3.2", "libssl3t64", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationRefused, res.State)
		require.Contains(t, pkgState(res, "libssl3t64").Reason, "remediation.deny")
		require.Empty(t, installCalls(f))
	})

	t.Run("removal in the simulation refuses", func(t *testing.T) {
		f := newApt()
		f.extraSim = []string{"Remv libfoo1 [1.0]"}
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationRefused, res.State)
		require.Contains(t, res.Reason, "would remove libfoo1")
		require.Empty(t, installCalls(f))
	})

	t.Run("kernel dependency refuses without allow_kernel", func(t *testing.T) {
		f := newApt()
		f.extraSim = []string{"Inst linux-image-6.8.0-45-generic (6.8.0-45.45 Ubuntu:24.04/noble-updates [amd64])"}
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationRefused, res.State)
		require.Contains(t, res.Reason, "allow_kernel")
		require.Empty(t, installCalls(f))
	})

	t.Run("kernel with allow_kernel", func(t *testing.T) {
		f := newApt()
		f.extraSim = []string{"Inst linux-image-6.8.0-45-generic (6.8.0-45.45 Ubuntu:24.04/noble-updates [amd64])"}
		res, _ := runHelper(t, on+"  allow_kernel: true\n", order("1", "linux-image-generic", "6.8.0.45"), f, true)
		require.Equal(t, agentproto.RemediationSucceeded, res.State, res.Reason)
		require.True(t, res.RebootRequired)
		require.Len(t, installCalls(f), 1)
		require.NotContains(t, strings.Join(f.calls, "\n"), "reboot", "never reboots")
	})

	t.Run("simulation fails", func(t *testing.T) {
		f := newApt()
		f.simRC = 100
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationFailed, res.State)
		require.Contains(t, pkgState(res, "openssl").Reason, "simulation failed")
		require.Empty(t, installCalls(f))
	})

	t.Run("install fails", func(t *testing.T) {
		f := newApt()
		f.installRC, f.installOut = 100, "E: Could not get lock /var/lib/dpkg/lock-frontend\n"
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationFailed, res.State)
		require.Contains(t, res.Reason, "dpkg is locked")
		require.Equal(t, agentproto.PkgFailed, pkgState(res, "openssl").State)
		require.Contains(t, res.Output, "Could not get lock")
	})

	t.Run("install exits 0 but nothing changed", func(t *testing.T) {
		f := newApt()
		f.noInstall = true
		res, _ := runHelper(t, on, order("1", "openssl", "3.0.13-0ubuntu3.2"), f, false)
		require.Equal(t, agentproto.RemediationFailed, res.State)
		require.Contains(t, pkgState(res, "openssl").Reason, "still below the target")
	})
}

func TestRemediateApplyBadRequests(t *testing.T) {
	p := remHost(t)
	f := &fakeApt{}
	h := &remApply{paths: p, cfgPath: "/nonexistent", run: f.run, now: time.Now}
	require.Equal(t, 0, h.apply(), "no request: a spurious start")

	require.NoError(t, os.MkdirAll(p.Dir, 0o700))
	for _, body := range []string{
		`{"id":"1","packages":[{"name":"openssl","version":"1.0; reboot"}]}`,
		`{"id":"1","packages":[{"name":"openssl","version":"1.0"}],"command":"reboot"}`,
		`{"id":"$(reboot)","packages":[{"name":"openssl","version":"1.0"}]}`,
		strings.Repeat("x", maxRemRequestBytes+1),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(p.Dir, remRequestFile), []byte(body), 0o600))
		require.Equal(t, 1, h.apply())
		require.NoFileExists(t, filepath.Join(p.Dir, remRequestFile), "removed, so the path unit stops")
	}
	require.Empty(t, f.calls)

	// A symlinked request is not followed.
	target := filepath.Join(t.TempDir(), "x")
	b, _ := json.Marshal(order("1", "openssl", "3.1"))
	require.NoError(t, os.WriteFile(target, b, 0o600))
	require.NoError(t, os.Symlink(target, filepath.Join(p.Dir, remRequestFile)))
	require.Equal(t, 1, h.apply())
	require.Empty(t, f.calls)
}

func TestSimulationRefusal(t *testing.T) {
	rc := RemediationConfig{Enabled: true, Deny: []string{"postgresql*"}}
	require.Empty(t, simulationRefusal([]byte("NOTE: simulation\nInst openssl [1] (2 x [amd64])\nConf openssl (2 x [amd64])\n"), rc))
	require.Contains(t, simulationRefusal([]byte("Inst libpq5:amd64 [1] (2)\nInst postgresql-16 [1] (2)\n"), rc), "postgresql-16")
	require.Contains(t, simulationRefusal([]byte("Purg x [1]\n"), rc), "would remove x")
	require.Contains(t, simulationRefusal([]byte("Inst uptight-agent [1] (2)\n"), rc), "uptight-agent")
}

func TestRemovedInPlan(t *testing.T) {
	out := "Reading package lists...\nThe following packages will be REMOVED:\n  uptvictim libfoo1:amd64* \n" +
		"The following packages will be upgraded:\n  uptconf\nE: Packages need to be removed but remove is disabled.\n"
	require.Equal(t, []string{"uptvictim", "libfoo1"}, removedInPlan([]byte(out)))
	require.Empty(t, removedInPlan([]byte("The following packages will be upgraded:\n  openssl\n")))

	// The helper refuses such a request.
	f := &fakeApt{installed: map[string]string{"uptconf": "1.0-1"}, candidates: map[string]string{"uptconf": "1.1-1"},
		simRC: 100, extraSim: strings.Split(out, "\n")}
	res, _ := runHelper(t, "remediation:\n  enabled: true\n", order("1", "uptconf", "1.1-1"), f, false)
	require.Equal(t, agentproto.RemediationRefused, res.State)
	require.Equal(t, "apt would remove uptvictim, libfoo1; nothing was installed", res.Reason)
	require.Empty(t, installCalls(f))
}
