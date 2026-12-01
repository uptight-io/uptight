package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent/selfupdate"
)

const selfupdatePkg = "uptight.io/uptight/internal/agent/selfupdate"

// runCmd runs uptight-release with args and returns its exit code, stdout
// and stderr.
func runCmd(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// keygen makes a key file in dir and returns its path and public key.
func keygenIn(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	path := filepath.Join(dir, name)
	code, out, errOut := runCmd("keygen", "-out", path)
	require.Equal(t, 0, code, errOut)
	pub := strings.TrimSpace(out)
	_, err := selfupdate.ParsePublicKey(pub)
	require.NoError(t, err)
	return path, pub
}

// buildAgent builds cmd/uptight-agent for this platform with version and
// key compiled in, into dir under its release name.
func buildAgent(t *testing.T, dir, version, key string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go is not in PATH")
	}
	out := filepath.Join(dir, selfupdate.BinaryName(version, runtime.GOOS, runtime.GOARCH))
	cmd := exec.Command(goBin, "build", "-trimpath", "-o", out,
		"-ldflags", "-s -w -X main.Version="+version+" -X "+selfupdatePkg+".ReleaseKey="+key+
			" -X "+selfupdatePkg+".DefaultBaseURL=https://downloads.invalid/uptight-agent",
		"uptight.io/uptight/cmd/uptight-agent")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, string(b))
	return out
}

var (
	buildOnce sync.Once
	built     struct {
		dir, key, pub, bin string
	}
)

// sharedBuild is one key and one 0.0.2 agent built with it, shared by the
// tests (a build takes a few seconds).
func sharedBuild(t *testing.T) (dir, key, pub, bin string) {
	t.Helper()
	buildOnce.Do(func() {
		d, err := os.MkdirTemp("", "uptight-release-test-")
		require.NoError(t, err)
		built.dir = d
		built.key, built.pub = keygenIn(t, d, "release.key")
		built.bin = buildAgent(t, d, "0.0.2", built.pub)
	})
	if built.bin == "" {
		t.Fatal("the shared build failed")
	}
	return built.dir, built.key, built.pub, built.bin
}

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		_ = os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	path, _ := keygenIn(t, dir, "k")
	fi, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	code, _, errOut := runCmd("keygen", "-out", path)
	require.Equal(t, 1, code)
	require.Contains(t, errOut, "file exists", "an existing key is never overwritten")
	code, _, _ = runCmd("keygen")
	require.Equal(t, 2, code)

	_, err = readKey(path)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(path, 0o644))
	_, err = readKey(path)
	require.ErrorContains(t, err, "readable by group or others; chmod 600 it")
	bad := filepath.Join(dir, "bad")
	require.NoError(t, os.WriteFile(bad, []byte("uptight-release-private-key-v1\nAAAA\n"), 0o600))
	_, err = readKey(bad)
	require.ErrorContains(t, err, "not 32 bytes")
	require.NoError(t, os.WriteFile(bad, []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600))
	_, err = readKey(bad)
	require.ErrorContains(t, err, "not an uptight-release private key file")
}

func TestSignAndVerify(t *testing.T) {
	_, key, pub, bin := sharedBuild(t)
	work := t.TempDir()
	cp := filepath.Join(work, filepath.Base(bin))
	data, err := os.ReadFile(bin)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cp, data, 0o755))

	code, out, errOut := runCmd("sign", "-key", key, "-pub", pub, "-version", "0.0.2", cp, cp+".sig")
	require.Equal(t, 0, code, errOut)
	require.Contains(t, out, "signed "+filepath.Base(cp)+" ("+runtime.GOOS+"/"+runtime.GOARCH+", sha256 ")
	raw, err := os.ReadFile(cp + ".sig")
	require.NoError(t, err)
	sig, err := selfupdate.ParseSig(raw)
	require.NoError(t, err)
	require.Equal(t, "0.0.2", sig.Version)

	code, out, errOut = runCmd("verify", "-pub", pub, cp)
	require.Equal(t, 0, code, errOut)
	require.Contains(t, out, "OK "+filepath.Base(cp)+": 0.0.2 "+runtime.GOOS+"/"+runtime.GOARCH)

	t.Run("tampered binary", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), filepath.Base(cp))
		require.NoError(t, os.WriteFile(bad, append(append([]byte(nil), data...), 0), 0o755))
		require.NoError(t, os.WriteFile(bad+".sig", raw, 0o644))
		code, _, errOut := runCmd("verify", "-pub", pub, bad)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "does not match the signed")
	})
	t.Run("another key", func(t *testing.T) {
		_, otherPub := keygenIn(t, t.TempDir(), "other.key")
		code, _, errOut := runCmd("verify", "-pub", otherPub, cp)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "does not verify")
	})
	t.Run("renamed to another version", func(t *testing.T) {
		d := t.TempDir()
		other := filepath.Join(d, selfupdate.BinaryName("0.0.3", runtime.GOOS, runtime.GOARCH))
		require.NoError(t, os.WriteFile(other, data, 0o755))
		require.NoError(t, os.WriteFile(other+".sig", raw, 0o644))
		code, _, errOut := runCmd("verify", "-pub", pub, other)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "signed as version 0.0.2")
	})
	t.Run("sign refuses a mislabelled platform", func(t *testing.T) {
		goos := "linux"
		if runtime.GOOS == "linux" {
			goos = "freebsd"
		}
		mis := filepath.Join(t.TempDir(), selfupdate.BinaryName("0.0.2", goos, runtime.GOARCH))
		require.NoError(t, os.WriteFile(mis, data, 0o755))
		code, _, errOut := runCmd("sign", "-key", key, "-version", "0.0.2", mis)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "built for "+runtime.GOOS+"/"+runtime.GOARCH+", but its name says "+goos)
		require.NoFileExists(t, mis+".sig")
	})
	t.Run("sign refuses a wrong name or version", func(t *testing.T) {
		code, _, errOut := runCmd("sign", "-key", key, "-version", "0.0.3", cp)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "the name must be uptight-agent-0.0.3-<goos>-<goarch>[.exe]")
		code, _, errOut = runCmd("sign", "-key", key, "-version", "v0.0.2", cp)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "is not x.y.z")
	})
	t.Run("sign refuses a binary stamped with another version", func(t *testing.T) {
		d := t.TempDir()
		other := filepath.Join(d, selfupdate.BinaryName("0.0.3", runtime.GOOS, runtime.GOARCH))
		require.NoError(t, os.WriteFile(other, data, 0o755))
		code, _, errOut := runCmd("sign", "-key", key, "-version", "0.0.3", other)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, `the new binary says "uptight-agent 0.0.2", not "uptight-agent 0.0.3"`)
		require.NoFileExists(t, other+".sig")

		// For another platform it cannot run; the version string must at
		// least be in the binary.
		goos := "linux"
		if runtime.GOOS == "linux" {
			goos = "freebsd"
		}
		note, err := checkVersion(t.Context(), other, data, selfupdate.Release{Version: "0.0.2", GOOS: goos, GOARCH: runtime.GOARCH})
		require.NoError(t, err)
		require.Contains(t, note, "version not run here (built for "+goos+"/")
		_, err = checkVersion(t.Context(), other, data, selfupdate.Release{Version: "9.8.7", GOOS: goos, GOARCH: runtime.GOARCH})
		require.ErrorContains(t, err, "the version 9.8.7 is nowhere in it: it was not built with -X main.Version=9.8.7")
	})
	t.Run("sign refuses a key that does not match -pub", func(t *testing.T) {
		_, otherPub := keygenIn(t, t.TempDir(), "other.key")
		code, _, errOut := runCmd("sign", "-key", key, "-pub", otherPub, "-version", "0.0.2", cp)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "-key does not match -pub")
	})
	t.Run("sign refuses a binary built with another key", func(t *testing.T) {
		otherKey, otherPub := keygenIn(t, t.TempDir(), "other.key")
		code, _, errOut := runCmd("sign", "-key", otherKey, "-pub", otherPub, "-version", "0.0.2", cp)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "was not built with this release key")
	})
	t.Run("sign refuses something that is not the agent", func(t *testing.T) {
		d := t.TempDir()
		notAgent := filepath.Join(d, selfupdate.BinaryName("0.0.2", runtime.GOOS, runtime.GOARCH))
		require.NoError(t, os.WriteFile(notAgent, []byte("#!/bin/sh\necho hi\n"), 0o755))
		code, _, errOut := runCmd("sign", "-key", key, "-version", "0.0.2", notAgent)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "not a Go binary")
	})
}

// TestKeyList: agents built with a list of release keys (the current key
// and a spare) are signed with either key; -pub takes the list.
func TestKeyList(t *testing.T) {
	_, sharedKey, sharedPub, sharedBin := sharedBuild(t)
	dir := t.TempDir()
	key1, pub1 := keygenIn(t, dir, "release-1.key")
	key2, pub2 := keygenIn(t, dir, "release-2.key")
	key3, _ := keygenIn(t, dir, "release-3.key")
	list := pub1 + "," + pub2
	bin := buildAgent(t, dir, "0.0.2", list)

	// The spare key signs alone: the current one is lost.
	code, out, errOut := runCmd("sign", "-key", key2, "-pub", list+"\n", "-version", "0.0.2", bin)
	require.Equal(t, 0, code, errOut)
	require.Contains(t, out, "signed "+filepath.Base(bin))
	for _, pub := range []string{list, pub2, pub2 + "," + pub1} {
		code, out, errOut = runCmd("verify", "-pub", pub, bin)
		require.Equal(t, 0, code, errOut)
		require.Contains(t, out, "OK "+filepath.Base(bin))
	}
	code, _, errOut = runCmd("verify", "-pub", pub1, bin)
	require.Equal(t, 1, code)
	require.Contains(t, errOut, "does not verify with this build's release key")

	// The current key signs too.
	code, _, errOut = runCmd("sign", "-key", key1, "-pub", list, "-version", "0.0.2", bin)
	require.Equal(t, 0, code, errOut)
	code, _, errOut = runCmd("verify", "-pub", list, bin)
	require.Equal(t, 0, code, errOut)

	t.Run("a key outside the list", func(t *testing.T) {
		code, _, errOut := runCmd("sign", "-key", key3, "-pub", list, "-version", "0.0.2", bin)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "-key is none of the 2 keys in -pub")
	})
	t.Run("a binary built with another list", func(t *testing.T) {
		// sharedBin has sharedPub alone; the list naming it and pub2 is
		// not what it was built with, so it could not use the spare key.
		cp := filepath.Join(t.TempDir(), filepath.Base(sharedBin))
		data, err := os.ReadFile(sharedBin)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(cp, data, 0o755))
		code, _, errOut := runCmd("sign", "-key", sharedKey, "-pub", sharedPub+","+pub2, "-version", "0.0.2", cp)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "was not built with this release key list")
		require.NoFileExists(t, cp+".sig")
		// One key of the list is not the list.
		code, _, errOut = runCmd("sign", "-key", key2, "-pub", pub2, "-version", "0.0.2", bin)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "was not built with this release key list")
		code, _, errOut = runCmd("sign", "-key", key1, "-pub", pub1, "-version", "0.0.2", bin)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "was not built with this release key list")
		// The list in another order is another string.
		code, _, errOut = runCmd("sign", "-key", key1, "-pub", pub2+","+pub1, "-version", "0.0.2", bin)
		require.Equal(t, 1, code)
		require.Contains(t, errOut, "was not built with this release key list")
	})
	t.Run("malformed lists", func(t *testing.T) {
		for _, bad := range []string{list + ",", list + "," + pub1, pub1 + ", " + pub2, list + "," + sharedPub + "," + pub2} {
			code, _, errOut := runCmd("sign", "-key", key1, "-pub", bad, "-version", "0.0.2", bin)
			require.Equal(t, 1, code, bad)
			require.Contains(t, errOut, "-pub: ", bad)
			code, _, errOut = runCmd("verify", "-pub", bad, bin)
			require.Equal(t, 1, code, bad)
			require.Contains(t, errOut, "-pub: ", bad)
		}
	})
}

func TestContainsList(t *testing.T) {
	for _, tc := range []struct {
		data, list string
		want       bool
	}{
		{"xxA,Byy", "A,B", true},
		{"A,B", "A,B", true},
		{"xxA,Byy", "B", false},
		{"xxA,Byy", "A", false},
		{"xxA,B,Cyy", "A,B", false},
		{"xxB,Cyy..A,Byy", "A,B", true},
		{"A,B..xxBzz", "B", true},
		{"", "A", false},
	} {
		require.Equal(t, tc.want, containsList([]byte(tc.data), tc.list), "%q in %q", tc.list, tc.data)
	}
}

func TestLdflagVersion(t *testing.T) {
	for in, want := range map[string]string{
		"-s -w -X main.Version=0.10.0 -X x.ReleaseKey=k": "0.10.0",
		"-X=main.Version=0.10.1":                         "0.10.1",
		"--X main.Version=0.10.2":                        "0.10.2",
		"-X 'main.Version=0.10.3'":                       "0.10.3",
		`-X main.Version="0.10.4"`:                       "0.10.4",
		"-X main.Version=0.1.0 -X main.Version=0.2.0":    "0.2.0",
	} {
		got, ok := ldflagVersion(in)
		require.True(t, ok, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "-s -w", "-X other.Version=1.0.0", "-X", "-X main.Versionx=1"} {
		_, ok := ldflagVersion(in)
		require.False(t, ok, in)
	}
}

// fakeClock is a settable clock.
type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

// TestEndToEndSelfUpdate builds two real agents (0.0.1 and 0.0.2) with a
// test release key, signs 0.0.2, serves it over TLS, lets an Updater
// running "as" 0.0.1 replace a temp copy of the 0.0.1 binary, and checks
// that the binary now at that path reports 0.0.2; then rolls back and
// checks it reports 0.0.1 again.
func TestEndToEndSelfUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two agents; run without -short")
	}
	dir, key, pub, v2 := sharedBuild(t)
	v1 := buildAgent(t, t.TempDir(), "0.0.1", pub)
	code, _, errOut := runCmd("sign", "-key", key, "-pub", pub, "-version", "0.0.2", v2)
	require.Equal(t, 0, code, errOut)

	srv := httptest.NewTLSServer(http.StripPrefix("/agent/0.0.2/", http.FileServer(http.Dir(dir))))
	t.Cleanup(srv.Close)

	install, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	exe := filepath.Join(install, "uptight-agent")
	data, err := os.ReadFile(v1)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(exe, data, 0o755))
	require.Equal(t, "uptight-agent 0.0.1\n", agentVersion(t, exe))

	clock := &fakeClock{t: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)}
	state := t.TempDir()
	// The installed agent's agent.yaml, which the new binary's selftest
	// loads before the swap: an enrolled agent (agent.key, no token).
	require.NoError(t, os.WriteFile(filepath.Join(state, "agent.key"), []byte("k"), 0o600))
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte("central_url: https://central.invalid\nstate_dir: "+state+"\n"), 0o600))
	updater := func(version string) *selfupdate.Updater {
		return &selfupdate.Updater{Version: version, StateDir: state, BaseURL: srv.URL + "/agent", Key: pub,
			Executable: func() (string, error) { return exe, nil }, Now: clock.Now, Client: srv.Client(),
			Supervised: func() bool { return true }, ConfigPath: cfgPath}
	}
	u1 := updater("0.0.1")
	require.True(t, u1.Status().OK, u1.Status().Reason)

	// A signed release whose selftest refuses this host's agent.yaml (here
	// a key no version knows) is never swapped in.
	badCfg := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(badCfg, []byte("central_url: https://central.invalid\nstate_dir: "+state+"\nnew_key: 1\n"), 0o600))
	refused := updater("0.0.1")
	refused.ConfigPath = badCfg
	err = refused.Apply(context.Background(), "0.0.2")
	require.ErrorContains(t, err, "0.0.2 was not installed: the new binary failed `selftest` (it would not start here): exit status 78: agent config error: ")
	require.ErrorContains(t, err, "new_key")
	require.Equal(t, "uptight-agent 0.0.1\n", agentVersion(t, exe), "the installed binary is untouched")
	require.NoFileExists(t, exe+".previous")
	o, err := refused.LastOutcome()
	require.NoError(t, err)
	require.Equal(t, "failed", o.State)

	// The selftest runs in the agent's working directory: an agent.yaml
	// with a relative state_dir (enrolled: state/agent.key) passes there,
	// and would fail in the binary's own directory.
	work := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(work, "state"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(work, "state", "agent.key"), []byte("k"), 0o600))
	relCfg := filepath.Join(work, "agent.yaml")
	require.NoError(t, os.WriteFile(relCfg, []byte("central_url: https://central.invalid\nstate_dir: state\n"), 0o600))
	require.NoError(t, selfupdate.RunSelftest(context.Background(), v2, "0.0.2", relCfg, work))
	err = selfupdate.RunSelftest(context.Background(), v2, "0.0.2", relCfg, "")
	require.ErrorContains(t, err, "enrollment_token is required")

	// The same release, with an agent.yaml it accepts, is installed.
	clock.t = clock.t.Add(time.Hour)
	require.NoError(t, u1.Apply(context.Background(), "0.0.2"))
	require.Equal(t, "uptight-agent 0.0.2\n", agentVersion(t, exe), "the new binary is in place and runs")
	require.Equal(t, "uptight-agent 0.0.1\n", agentVersion(t, exe+".previous"))

	// The new binary starts, but never reaches central: rolled back.
	u2 := updater("0.0.2")
	require.False(t, u2.Boot())
	clock.t = clock.t.Add(selfupdate.DefaultConfirmWindow)
	require.True(t, u2.CheckDeadline())
	require.Equal(t, "uptight-agent 0.0.1\n", agentVersion(t, exe), "the previous binary is back")
	o, err = u2.LastOutcome()
	require.NoError(t, err)
	require.Equal(t, "rolled_back", o.State)

	// Again an hour later; this time it reaches central and is kept.
	clock.t = clock.t.Add(time.Hour)
	require.NoError(t, updater("0.0.1").Apply(context.Background(), "0.0.2"))
	u2 = updater("0.0.2")
	require.False(t, u2.Boot())
	u2.Confirm()
	require.Equal(t, "uptight-agent 0.0.2\n", agentVersion(t, exe))
	require.NoFileExists(t, exe+".previous")

	// The installed 0.0.2 refuses to go back to 0.0.1.
	require.ErrorContains(t, updater("0.0.2").Apply(context.Background(), "0.0.1"), "not newer")

	// A release correctly signed as 0.0.3 whose binary does not run as
	// 0.0.3 (here: it is 0.0.2) is refused by the trial run before the
	// swap; the installed binary is untouched.
	bad, err := os.ReadFile(v2)
	require.NoError(t, err)
	sum := sha256.Sum256(bad)
	rel := selfupdate.Release{Version: "0.0.3", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, SHA256: hex.EncodeToString(sum[:])}
	priv, err := readKey(key)
	require.NoError(t, err)
	relDir := filepath.Join(dir, "0.0.3")
	require.NoError(t, os.MkdirAll(relDir, 0o755))
	name := selfupdate.BinaryName("0.0.3", runtime.GOOS, runtime.GOARCH)
	require.NoError(t, os.WriteFile(filepath.Join(relDir, name), bad, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(relDir, name+".sig"), selfupdate.FormatSig(rel, ed25519.Sign(priv, rel.Message())), 0o644))
	srv3 := httptest.NewTLSServer(http.StripPrefix("/agent/", http.FileServer(http.Dir(dir))))
	t.Cleanup(srv3.Close)
	u3 := updater("0.0.2")
	u3.BaseURL, u3.Client = srv3.URL+"/agent", srv3.Client()
	err = u3.Apply(context.Background(), "0.0.3")
	require.ErrorContains(t, err, `0.0.3 was not installed: the new binary says "uptight-agent 0.0.2", not "uptight-agent 0.0.3"`)
	require.Equal(t, "uptight-agent 0.0.2\n", agentVersion(t, exe))
	require.NoFileExists(t, exe+".previous")
	o, err = u3.LastOutcome()
	require.NoError(t, err)
	require.Equal(t, "failed", o.State)
}

// agentVersion runs `<exe> version`.
func agentVersion(t *testing.T, exe string) string {
	t.Helper()
	out, err := exec.Command(exe, "version").Output()
	require.NoError(t, err)
	return string(out)
}
