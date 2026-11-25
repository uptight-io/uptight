package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The remediation units: uptight-agent-remediate.path starts
// uptight-agent-remediate.service, which runs `uptight-agent remediate-apply`
// (internal/agent/remediate_apply.go) as root. The maintainer scripts
// handle the path unit by hand and never touch the service.

func TestRemediateUnits(t *testing.T) {
	svc := readDeb(t, "uptight-agent-remediate.service")
	for _, want := range []string{"Type=oneshot", "User=root",
		"ExecStart=/usr/bin/uptight-agent remediate-apply -c /etc/uptight/agent.yaml",
		"TimeoutStartSec=1h", "KillMode=process", "NEEDRESTART_SUSPEND=1", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"} {
		require.Contains(t, svc, want)
	}
	code := noComments(svc)
	for _, bad := range []string{"[Install]", "PartOf=", "BindsTo=", "Requires=", "Requisite=", "uptight-agent.service", "reboot"} {
		require.NotContains(t, code, bad)
	}

	path := readDeb(t, "uptight-agent-remediate.path")
	for _, want := range []string{"PathExists=/var/lib/uptight-agent/remediate/request",
		"Unit=uptight-agent-remediate.service", "[Install]", "WantedBy=paths.target"} {
		require.Contains(t, path, want)
	}
	require.NotContains(t, readDeb(t, "uptight-agent.service"), "uptight-agent-remediate")

	rules := readDeb(t, "rules")
	for _, want := range []string{
		"install -D -m 0644 debian/uptight-agent-remediate.service $$d/uptight-agent-remediate.service",
		"install -D -m 0644 debian/uptight-agent-remediate.path $$d/uptight-agent-remediate.path",
	} {
		require.Contains(t, rules, want)
	}
}

func TestRemediateUnitsMaintainerBlocks(t *testing.T) {
	bin := t.TempDir()
	logf := filepath.Join(t.TempDir(), "log")
	for _, name := range []string{"deb-systemd-helper", "deb-systemd-invoke", "systemctl"} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name),
			[]byte("#!/bin/sh\necho \"$(basename \"$0\") $*\" >> \""+logf+"\"\nexit 0\n"), 0o755))
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	logged := func() []string {
		raw, err := os.ReadFile(logf)
		if os.IsNotExist(err) {
			return nil
		}
		require.NoError(t, err)
		require.NoError(t, os.Remove(logf))
		return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	var all []string

	postinst := shellBlock(t, filepath.Join(debDir, "uptight-agent.postinst"), "remediate_units_postinst")
	run := t.TempDir()
	dir := filepath.Join(t.TempDir(), "uptight-agent", "remediate")
	_, err := runShell(t, postinst, `remediate_units_postinst "$1" "$2"`, run, dir)
	require.NoError(t, err)
	fi, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o700), fi.Mode().Perm())
	got := logged()
	require.Equal(t, []string{
		"deb-systemd-helper unmask uptight-agent-remediate.path",
		"deb-systemd-helper --quiet was-enabled uptight-agent-remediate.path",
		"deb-systemd-helper enable uptight-agent-remediate.path",
		"systemctl --system daemon-reload",
		"deb-systemd-invoke start uptight-agent-remediate.path",
	}, got)
	all = append(all, got...)

	prerm := shellBlock(t, filepath.Join(debDir, "uptight-agent.prerm"), "remediate_units_prerm")
	_, err = runShell(t, "set -e\n"+prerm, `remediate_units_prerm "$1" "$2"`, "remove", run)
	require.NoError(t, err)
	got = logged()
	require.Equal(t, []string{"deb-systemd-invoke stop uptight-agent-remediate.path"}, got)
	all = append(all, got...)
	_, err = runShell(t, "set -e\n"+prerm, `remediate_units_prerm "$1" "$2"`, "upgrade", run)
	require.NoError(t, err, "returns 0 under set -e")
	require.Empty(t, logged())

	postrm := shellBlock(t, filepath.Join(debDir, "uptight-agent.postrm"), "remediate_units_postrm")
	_, err = runShell(t, "set -e\n"+postrm, `remediate_units_postrm "$1" "$2" "$3"`, "remove", run, dir)
	require.NoError(t, err)
	got = logged()
	require.Contains(t, got, "deb-systemd-helper mask uptight-agent-remediate.path")
	require.DirExists(t, dir)
	all = append(all, got...)
	_, err = runShell(t, "set -e\n"+postrm, `remediate_units_postrm "$1" "$2" "$3"`, "purge", run, dir)
	require.NoError(t, err)
	got = logged()
	require.Contains(t, got, "deb-systemd-helper purge uptight-agent-remediate.path")
	require.NoDirExists(t, dir)
	all = append(all, got...)

	for _, l := range all {
		require.NotContains(t, l, "uptight-agent-remediate.service")
	}
	for script, call := range map[string]string{
		"uptight-agent.postinst": "\tremediate_units_postinst /run/systemd/system /var/lib/uptight-agent/remediate\n",
		"uptight-agent.prerm":    "\nremediate_units_prerm \"$1\" /run/systemd/system\n",
		"uptight-agent.postrm":   "\nremediate_units_postrm \"$1\" /run/systemd/system /var/lib/uptight-agent/remediate\n",
	} {
		s := readDeb(t, script)
		require.Equal(t, 1, strings.Count(s, call), "%s must call its block once: %q", script, call)
		require.NotContains(t, s, "uptight-agent-remediate.service", "%s must never touch the remediation service", script)
	}
}
