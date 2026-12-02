package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// releaseServer serves files by path over TLS and counts requests.
type releaseServer struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int
	// noLength serves bodies without a Content-Length (chunked).
	noLength bool
}

func newReleaseServer(t *testing.T) *releaseServer {
	t.Helper()
	rs := &releaseServer{files: map[string][]byte{}, hits: map[string]int{}}
	rs.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		b, ok := rs.files[r.URL.Path]
		rs.hits[r.URL.Path]++
		noLength := rs.noLength
		rs.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if noLength {
			w.WriteHeader(http.StatusOK)
			for i := 0; i < len(b); i += 512 {
				_, _ = w.Write(b[i:min(i+512, len(b))])
				w.(http.Flusher).Flush()
			}
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *releaseServer) put(path string, b []byte) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.files[path] = b
}

func (rs *releaseServer) hit(path string) int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.hits[path]
}

// fixture is an installed agent at version "1.0.0" in a temp directory,
// an Updater for it, and a release server.
type fixture struct {
	t     *testing.T
	dir   string // holds the executable
	exe   string
	state string
	priv  ed25519.PrivateKey
	pub   string
	srv   *releaseServer
	clock *fakeClock
	fs    FS
	goos  string
	// probeErr is what the fake Probe returns; probed lists its calls as
	// "<path> <version>".
	probeErr error
	probed   []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv := testKey(t)
	// The Updater resolves symlinks (on macOS /var is one).
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{t: t, dir: dir, exe: filepath.Join(dir, "uptight-agent"), state: t.TempDir(), priv: priv,
		pub: base64.StdEncoding.EncodeToString(pub), srv: newReleaseServer(t),
		clock: &fakeClock{t: time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)}, goos: "linux"}
	require.NoError(t, os.WriteFile(f.exe, []byte("old binary 1.0.0"), 0o755))
	return f
}

// updater is the Updater of the binary running version.
func (f *fixture) updater(version string) *Updater {
	return &Updater{
		Version: version, StateDir: f.state, BaseURL: f.srv.URL + "/rel/", Key: f.pub,
		Executable: func() (string, error) { return f.exe, nil },
		Now:        f.clock.Now, Client: f.srv.Client(), FS: f.fs, GOOS: f.goos, GOARCH: "amd64",
		Supervised: func() bool { return true },
		// The fake binaries are text: the trial run checks the download is
		// complete and in the executable's directory, then answers probeErr.
		Probe: func(_ context.Context, path, version string) error {
			f.probed = append(f.probed, filepath.Base(path)+" "+version)
			require.Equal(f.t, f.dir, filepath.Dir(path))
			f.srv.mu.Lock()
			want := f.srv.files["/rel/"+version+"/"+BinaryName(version, f.goos, "amd64")]
			f.srv.mu.Unlock()
			require.Equal(f.t, string(want), f.read(path), "probed after the download is verified")
			return f.probeErr
		},
	}
}

// publish serves bin as version for linux/amd64 (or f.goos), signed.
func (f *fixture) publish(version string, bin []byte) {
	name := BinaryName(version, f.goos, "amd64")
	f.srv.put("/rel/"+version+"/"+name, bin)
	f.srv.put("/rel/"+version+"/"+name+".sig", signed(f.priv, Release{Version: version, GOOS: f.goos, GOARCH: "amd64"}, bin))
}

func (f *fixture) read(path string) string {
	f.t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(f.t, err)
	return string(b)
}

func (f *fixture) outcome() *agentproto.UpgradeOutcome {
	f.t.Helper()
	o, err := readOutcome(f.state)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	require.NoError(f.t, err)
	return o
}

func (f *fixture) pending() Pending {
	f.t.Helper()
	p, err := readPending(f.state)
	require.NoError(f.t, err)
	return p
}

// noTemps checks that no download is left next to the executable.
func (f *fixture) noTemps() {
	f.t.Helper()
	m, err := filepath.Glob(filepath.Join(f.dir, tempPrefix+"*"))
	require.NoError(f.t, err)
	require.Empty(f.t, m)
}

func TestApplySwapsInTheSignedRelease(t *testing.T) {
	for _, noLength := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", noLength), func(t *testing.T) {
			f := newFixture(t)
			f.srv.noLength = noLength
			f.publish("1.0.1", []byte("new binary 1.0.1"))
			u := f.updater("1.0.0")
			require.True(t, u.Status().OK, u.Status().Reason)
			require.NoError(t, u.Apply(context.Background(), "1.0.1"))

			require.Equal(t, "new binary 1.0.1", f.read(f.exe))
			require.Equal(t, "old binary 1.0.0", f.read(f.exe+previousSuffix))
			fi, err := os.Stat(f.exe)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o755), fi.Mode().Perm())
			p := f.pending()
			require.Equal(t, Pending{From: "1.0.0", To: "1.0.1", At: f.clock.Now(), Deadline: f.clock.Now().Add(10 * time.Minute)}, p)
			f.noTemps()
			o, err := u.LastOutcome()
			require.NoError(t, err)
			require.Nil(t, o, "no outcome until the new binary reports")
		})
	}
}

// TestApplyKeyList: an agent built with a list of release keys accepts a
// release signed with any one of them (a rotation to the spare key after
// the current one is lost), and still refuses any other key.
func TestApplyKeyList(t *testing.T) {
	spare, sparePriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	third, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	name := BinaryName("1.0.1", "linux", "amd64")
	rel := Release{Version: "1.0.1", GOOS: "linux", GOARCH: "amd64"}
	bin := []byte("new binary 1.0.1")
	list := func(f *fixture, more ...ed25519.PublicKey) string {
		return f.pub + "," + FormatPublicKeys(more)
	}

	t.Run("signed by the spare key only", func(t *testing.T) {
		f := newFixture(t)
		f.srv.put("/rel/1.0.1/"+name, bin)
		f.srv.put("/rel/1.0.1/"+name+".sig", signed(sparePriv, rel, bin))
		u := f.updater("1.0.0")
		u.Key = list(f, spare, third)
		require.True(t, u.Status().OK, u.Status().Reason)
		require.NoError(t, u.Apply(context.Background(), "1.0.1"))
		require.Equal(t, "new binary 1.0.1", f.read(f.exe))
	})
	t.Run("signed by the current key", func(t *testing.T) {
		f := newFixture(t)
		f.publish("1.0.1", bin)
		u := f.updater("1.0.0")
		u.Key = list(f, spare)
		require.NoError(t, u.Apply(context.Background(), "1.0.1"))
		require.Equal(t, "new binary 1.0.1", f.read(f.exe))
	})
	t.Run("signed by a key not in the list", func(t *testing.T) {
		f := newFixture(t)
		f.srv.put("/rel/1.0.1/"+name, bin)
		f.srv.put("/rel/1.0.1/"+name+".sig", signed(otherPriv, rel, bin))
		u := f.updater("1.0.0")
		u.Key = list(f, spare)
		err := u.Apply(context.Background(), "1.0.1")
		require.ErrorContains(t, err, "does not verify with any of this build's 2 release keys")
		require.Equal(t, "old binary 1.0.0", f.read(f.exe))
		require.Zero(t, f.srv.hit("/rel/1.0.1/"+name), "refused before the binary is downloaded")
		require.Equal(t, "invalid", f.outcome().State)
	})
	t.Run("a malformed list disables self-update", func(t *testing.T) {
		f := newFixture(t)
		f.publish("1.0.1", bin)
		for _, bad := range []string{
			f.pub + ",",
			f.pub + "," + f.pub,
			list(f, spare, third, third[:0]),
			f.pub + "," + FormatPublicKeys([]ed25519.PublicKey{spare, third}) + "," + base64.StdEncoding.EncodeToString(otherPriv.Public().(ed25519.PublicKey)),
		} {
			u := f.updater("1.0.0")
			u.Key = bad
			require.Equal(t, ReasonBadKey, u.Status().Reason, bad)
			require.ErrorContains(t, u.Apply(context.Background(), "1.0.1"), ReasonBadKey, bad)
		}
		require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	})
}

func TestApplyRefusesNonNewerVersions(t *testing.T) {
	for _, v := range []string{"0.9.9", "1.0.0", "1.0.1-rc1", "v1.0.1", ""} {
		t.Run(v, func(t *testing.T) {
			f := newFixture(t)
			f.publish("0.9.9", []byte("older"))
			f.publish("1.0.0", []byte("same"))
			u := f.updater("1.0.0")
			err := u.Apply(context.Background(), v)
			require.Error(t, err)
			require.Equal(t, "old binary 1.0.0", f.read(f.exe))
			require.Zero(t, f.srv.hit("/rel/"+v+"/"+BinaryName(v, "linux", "amd64")+".sig"), "nothing is downloaded")
			if _, ok := agentproto.ParseStrictVersion(v); ok {
				require.Equal(t, "invalid", f.outcome().State)
			} else {
				require.Nil(t, f.outcome(), "an outcome always names a valid version")
			}
		})
	}
	t.Run("dev build", func(t *testing.T) {
		f := newFixture(t)
		require.ErrorContains(t, f.updater("dev").Apply(context.Background(), "1.0.1"), `this agent's version "dev" is not a release`)
	})
}

func TestApplyRefusesBadReleases(t *testing.T) {
	_, otherPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	name := BinaryName("1.0.1", "linux", "amd64")
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		state string
		want  string
	}{
		{"tampered binary", func(f *fixture) {
			f.publish("1.0.1", []byte("new binary 1.0.1"))
			f.srv.put("/rel/1.0.1/"+name, []byte("evil binary 1.0.1"))
		}, "invalid", "does not match the signed"},
		{"signed by another key", func(f *fixture) {
			bin := []byte("new binary 1.0.1")
			f.srv.put("/rel/1.0.1/"+name, bin)
			f.srv.put("/rel/1.0.1/"+name+".sig", signed(otherPriv, Release{Version: "1.0.1", GOOS: "linux", GOARCH: "amd64"}, bin))
		}, "invalid", "does not verify"},
		{"another version's signature", func(f *fixture) {
			bin := []byte("new binary 1.0.2")
			f.srv.put("/rel/1.0.1/"+name, bin)
			f.srv.put("/rel/1.0.1/"+name+".sig", signed(f.priv, Release{Version: "1.0.2", GOOS: "linux", GOARCH: "amd64"}, bin))
		}, "invalid", "for version 1.0.2, not 1.0.1"},
		{"another platform's binary", func(f *fixture) {
			bin := []byte("darwin binary")
			f.srv.put("/rel/1.0.1/"+name, bin)
			f.srv.put("/rel/1.0.1/"+name+".sig", signed(f.priv, Release{Version: "1.0.1", GOOS: "darwin", GOARCH: "amd64"}, bin))
		}, "invalid", "for darwin/amd64, not linux/amd64"},
		{"malformed sig", func(f *fixture) {
			f.publish("1.0.1", []byte("new binary 1.0.1"))
			f.srv.put("/rel/1.0.1/"+name+".sig", []byte("not a signature\n"))
		}, "invalid", "lines, want 6"},
		{"oversized sig", func(f *fixture) {
			f.publish("1.0.1", []byte("new binary 1.0.1"))
			f.srv.put("/rel/1.0.1/"+name+".sig", []byte(strings.Repeat("x", MaxSigBytes+1)))
		}, "failed", "larger than the 1024 byte limit"},
		{"not published", func(f *fixture) {}, "not_in_repo", "404 Not Found"},
		{"binary missing", func(f *fixture) {
			f.publish("1.0.1", []byte("new binary 1.0.1"))
			delete(f.srv.files, "/rel/1.0.1/"+name)
		}, "not_in_repo", "404 Not Found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			err := f.updater("1.0.0").Apply(context.Background(), "1.0.1")
			require.ErrorContains(t, err, tc.want)
			require.Equal(t, "old binary 1.0.0", f.read(f.exe))
			require.NoFileExists(t, f.exe+previousSuffix)
			require.NoFileExists(t, filepath.Join(f.state, pendingFile))
			f.noTemps()
			o := f.outcome()
			require.Equal(t, tc.state, o.State)
			require.Equal(t, "1.0.1", o.Version)
			require.Contains(t, o.Error, tc.want)
		})
	}

	t.Run("a bad signature is refused before the binary is downloaded", func(t *testing.T) {
		f := newFixture(t)
		bin := []byte("new binary 1.0.1")
		f.srv.put("/rel/1.0.1/"+name, bin)
		f.srv.put("/rel/1.0.1/"+name+".sig", signed(otherPriv, Release{Version: "1.0.1", GOOS: "linux", GOARCH: "amd64"}, bin))
		require.Error(t, f.updater("1.0.0").Apply(context.Background(), "1.0.1"))
		require.Zero(t, f.srv.hit("/rel/1.0.1/"+name))
	})
}

func TestApplySizeCap(t *testing.T) {
	for _, noLength := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", noLength), func(t *testing.T) {
			f := newFixture(t)
			f.srv.noLength = noLength
			f.publish("1.0.1", []byte(strings.Repeat("b", 4097)))
			u := f.updater("1.0.0")
			u.maxBinary = 4096
			err := u.Apply(context.Background(), "1.0.1")
			require.ErrorContains(t, err, "larger than the 4096 byte limit")
			require.Equal(t, "old binary 1.0.0", f.read(f.exe))
			f.noTemps()

			f.publish("1.0.1", []byte(strings.Repeat("b", 4096)))
			require.NoError(t, u.Apply(context.Background(), "1.0.1"), "exactly the cap is fine")
		})
	}
	require.Equal(t, 100<<20, MaxBinaryBytes)
}

func TestHTTPSOnly(t *testing.T) {
	f := newFixture(t)
	u := f.updater("1.0.0")
	u.BaseURL = "http://dl.example.com/rel"
	st := u.Status()
	require.False(t, st.OK)
	require.Equal(t, agentproto.UpgradeMethodSelf, st.Method)
	require.Equal(t, "upgrade_url must use https (set allow_insecure_http: true to override)", st.Reason)
	require.ErrorContains(t, u.Apply(context.Background(), "1.0.1"), "must use https")
	u.AllowHTTP = true
	require.True(t, u.Status().OK)

	t.Run("redirect to http is refused", func(t *testing.T) {
		f := newFixture(t)
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("the http server must not be reached")
		}))
		t.Cleanup(plain.Close)
		name := BinaryName("1.0.1", "linux", "amd64")
		redirect := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/"+name+".sig", http.StatusFound))
		t.Cleanup(redirect.Close)
		u := f.updater("1.0.0")
		u.BaseURL, u.Client = redirect.URL, redirect.Client()
		require.ErrorContains(t, u.Apply(context.Background(), "1.0.1"), "refusing a redirect")
		require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	})

	t.Run("redirect to https is followed", func(t *testing.T) {
		f := newFixture(t)
		f.publish("1.0.1", []byte("new binary 1.0.1"))
		front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, f.srv.URL+r.URL.Path, http.StatusFound)
		}))
		front.TLS = f.srv.TLS
		front.StartTLS()
		t.Cleanup(front.Close)
		u := f.updater("1.0.0")
		u.BaseURL = front.URL + "/rel"
		require.NoError(t, u.Apply(context.Background(), "1.0.1"))
		require.Equal(t, "new binary 1.0.1", f.read(f.exe))
	})
}

func TestStatusReasons(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mod    func(u *Updater)
		method string
		reason string
	}{
		{"ok", func(*Updater) {}, "self", ""},
		{"no key", func(u *Updater) { u.Key = "" }, "self", "this build has no release key"},
		{"bad key", func(u *Updater) { u.Key = "abc" }, "self", "this build's release key is malformed"},
		{"no url", func(u *Updater) { u.BaseURL = "" }, "self", "no upgrade_url is set and this build has none built in"},
		{"unsupervised", func(u *Updater) { u.Supervised = func() bool { return false } }, "self", ReasonUnsupervised},
		{"no supervisor check", func(u *Updater) { u.Supervised = nil }, "self", ReasonUnsupervised},
		{"read-only", func(u *Updater) { u.Writable = func(string) error { return errors.New("read-only file system") } },
			"self", "read-only file system"},
		{"container", func(u *Updater) { u.Container = true }, "", ReasonContainer},
		{"nix", func(u *Updater) {
			u.Executable = func() (string, error) { return "/nix/store/abc-uptight-agent/bin/uptight-agent", nil }
		}, "", ReasonNix},
		{"no executable", func(u *Updater) { u.Executable = func() (string, error) { return "", os.ErrNotExist } }, "",
			"cannot find the agent's executable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			u := f.updater("1.0.0")
			tc.mod(u)
			st := u.Status()
			require.Equal(t, tc.method, st.Method)
			require.Equal(t, tc.reason == "", st.OK, st)
			if tc.reason != "" {
				require.Contains(t, st.Reason, tc.reason)
			}
		})
	}

	t.Run("symlinked executable resolves to its real directory", func(t *testing.T) {
		f := newFixture(t)
		link := filepath.Join(t.TempDir(), "uptight-agent")
		require.NoError(t, os.Symlink(f.exe, link))
		f.publish("1.0.1", []byte("new binary 1.0.1"))
		u := f.updater("1.0.0")
		u.Executable = func() (string, error) { return link, nil }
		require.NoError(t, u.Apply(context.Background(), "1.0.1"))
		require.Equal(t, "new binary 1.0.1", f.read(f.exe))
		require.FileExists(t, f.exe+previousSuffix)
		fi, err := os.Lstat(link)
		require.NoError(t, err)
		require.NotZero(t, fi.Mode()&os.ModeSymlink, "the symlink is left alone")
	})
}

// applied returns a fixture where 1.0.0 swapped in 1.0.1 (not started yet).
func applied(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.publish("1.0.1", []byte("new binary 1.0.1"))
	require.NoError(t, f.updater("1.0.0").Apply(context.Background(), "1.0.1"))
	return f
}

func TestBootConfirm(t *testing.T) {
	f := applied(t)
	f.clock.Advance(30 * time.Second) // the service manager's restart delay
	u := f.updater("1.0.1")
	require.False(t, u.Boot())
	p := f.pending()
	require.Equal(t, 1, p.Starts)
	require.Equal(t, f.clock.Now().Add(10*time.Minute), p.Deadline, "the deadline counts from the first start")
	d, ok := u.Deadline()
	require.True(t, ok)
	require.Equal(t, p.Deadline, d)
	require.Equal(t, "waiting for 1.0.1 to reach central (until 2026-11-25T10:10:30Z)", u.Busy())

	f.clock.Advance(time.Minute)
	u.Confirm()
	require.NoFileExists(t, f.exe+previousSuffix)
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	o := f.outcome()
	require.Equal(t, "1.0.1", o.Version)
	require.Equal(t, "ok", o.State)
	require.Equal(t, f.clock.Now(), o.At)
	_, ok = u.Deadline()
	require.False(t, ok)
	require.False(t, u.CheckDeadline(), "nothing to roll back once confirmed")
	require.Equal(t, "new binary 1.0.1", f.read(f.exe))
	require.Empty(t, u.Busy())

	u.Confirm() // later pushes change nothing
	require.Equal(t, "ok", f.outcome().State)
}

func TestRollbackAfterDeadline(t *testing.T) {
	f := applied(t)
	u := f.updater("1.0.1")
	require.False(t, u.Boot())
	f.clock.Advance(9 * time.Minute)
	require.False(t, u.CheckDeadline())
	f.clock.Advance(time.Minute)
	require.True(t, u.CheckDeadline(), "restart into the previous binary")
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	require.NoFileExists(t, f.exe+previousSuffix)
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	o := f.outcome()
	require.Equal(t, StateRolledBack, o.State)
	require.Equal(t, "1.0.1", o.Version)
	require.Equal(t, "1.0.1 did not reach central within 10m0s; rolled back to 1.0.0", o.Error)
	u.Confirm() // a push after the rollback started confirms nothing
	require.Equal(t, StateRolledBack, f.outcome().State)

	// The previous binary starts again: nothing pending, the outcome stays.
	old := f.updater("1.0.0")
	require.False(t, old.Boot())
	require.Equal(t, StateRolledBack, f.outcome().State)
	require.Empty(t, old.Busy())
}

func TestRollbackOnLateRestart(t *testing.T) {
	f := applied(t)
	require.False(t, f.updater("1.0.1").Boot())
	f.clock.Advance(11 * time.Minute)
	// The second start (after a crash) comes after the deadline.
	require.True(t, f.updater("1.0.1").Boot())
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	require.Contains(t, f.outcome().Error, "1.0.1 did not reach central by 2026-11-25T10:10:00Z; rolled back to 1.0.0")
}

func TestRollbackOnCrashLoop(t *testing.T) {
	f := applied(t)
	for i := 1; i <= 3; i++ {
		require.False(t, f.updater("1.0.1").Boot(), "start %d", i)
		require.Equal(t, i, f.pending().Starts)
		f.clock.Advance(10 * time.Second)
	}
	require.True(t, f.updater("1.0.1").Boot(), "the fourth start rolls back")
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	o := f.outcome()
	require.Equal(t, StateRolledBack, o.State)
	require.Equal(t, "1.0.1 started 3 times without reaching central; rolled back to 1.0.0", o.Error)
}

func TestFailStartRollsBack(t *testing.T) {
	f := applied(t)
	require.False(t, f.updater("1.0.0").FailStart("x"), "not the new version")
	require.True(t, f.updater("1.0.1").FailStart("agent.yaml: unknown key"))
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	require.Equal(t, "1.0.1 could not start: agent.yaml: unknown key; rolled back to 1.0.0", f.outcome().Error)
	require.False(t, f.updater("1.0.1").FailStart("again"), "nothing pending any more")
}

// TestApplyProbesBeforeSwap: a signed release that does not start on this
// host (or says another version) is never swapped in: it would die before
// it could roll itself back.
func TestApplyProbesBeforeSwap(t *testing.T) {
	f := newFixture(t)
	f.publish("1.0.1", []byte("new binary 1.0.1"))
	f.probeErr = errors.New("the new binary does not run on this host: signal: illegal instruction")
	u := f.updater("1.0.0")
	err := u.Apply(context.Background(), "1.0.1")
	require.ErrorContains(t, err, "1.0.1 was not installed: the new binary does not run on this host: signal: illegal instruction")
	require.Len(t, f.probed, 1)
	require.True(t, strings.HasPrefix(f.probed[0], tempPrefix), f.probed[0])
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	require.NoFileExists(t, f.exe+previousSuffix)
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	require.NoFileExists(t, f.exe+pointerSuffix)
	f.noTemps()
	o := f.outcome()
	require.Equal(t, "1.0.1", o.Version)
	require.Equal(t, "failed", o.State)
	require.Contains(t, o.Error, "illegal instruction")
}

// TestPointerFollowsTheSwap: the swap records its state directory next to
// the executable; confirming or rolling back removes it, and a stale one
// is dropped at start.
func TestPointerFollowsTheSwap(t *testing.T) {
	f := applied(t)
	dir, err := readPointer(f.exe)
	require.NoError(t, err)
	require.Equal(t, f.state, dir)
	fi, err := os.Stat(f.exe + pointerSuffix)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	u := f.updater("1.0.1")
	require.False(t, u.Boot())
	require.FileExists(t, f.exe+pointerSuffix, "kept while the swap is unconfirmed")
	u.Confirm()
	require.NoFileExists(t, f.exe+pointerSuffix)

	f = applied(t)
	u = f.updater("1.0.1")
	require.False(t, u.Boot())
	f.clock.Advance(time.Hour)
	require.True(t, u.CheckDeadline())
	require.NoFileExists(t, f.exe+pointerSuffix)

	// A pointer to a directory without a swap is dropped by the next start.
	require.NoError(t, writePointer(f.exe, t.TempDir()))
	require.False(t, f.updater("1.0.0").Boot())
	require.NoFileExists(t, f.exe+pointerSuffix)
	require.NoError(t, os.WriteFile(f.exe+pointerSuffix, []byte("relative/dir\n"), 0o600))
	_, err = readPointer(f.exe)
	require.ErrorContains(t, err, "does not hold an absolute path")
	require.False(t, f.updater("1.0.0").Boot())
	require.NoFileExists(t, f.exe+pointerSuffix)
}

// TestFailStartFindsACustomStateDir: the new version refuses agent.yaml,
// so it does not know the configured state_dir and looks in the default
// one; the pointer next to the executable leads it to the swap.
func TestFailStartFindsACustomStateDir(t *testing.T) {
	f := applied(t) // the swap is recorded in f.state, the custom state_dir
	u := f.updater("1.0.1")
	u.StateDir = t.TempDir() // the default state directory: nothing there
	require.True(t, u.FailStart("agent.yaml: unknown key \"new_key\""))
	require.Equal(t, f.state, u.StateDir)
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	o := f.outcome()
	require.Equal(t, StateRolledBack, o.State)
	require.Equal(t, "1.0.1 could not start: agent.yaml: unknown key \"new_key\"; rolled back to 1.0.0", o.Error)
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	require.NoFileExists(t, f.exe+pointerSuffix)

	// The old binary (or any other version) finds nothing to roll back.
	f = applied(t)
	old := f.updater("1.0.0")
	old.StateDir = t.TempDir()
	require.False(t, old.FailStart("x"))
	require.Equal(t, "new binary 1.0.1", f.read(f.exe))
}

func TestBootOldVersionAfterSwap(t *testing.T) {
	f := applied(t)
	// The service manager started the old binary again (say it was
	// restored by hand after 1.0.1 died on every start before Boot): the
	// previous version runs again, so the swap is recorded as rolled back.
	require.False(t, f.updater("1.0.0").Boot())
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	o := f.outcome()
	require.Equal(t, StateRolledBack, o.State)
	require.Equal(t, "1.0.1 never reached central (it did not start, or exited before start-up); back on 1.0.0", o.Error)

	// The new binary did start (and got past start-up) but had not reached
	// central when the old one was put back: the outcome says how often.
	for n, want := range map[int]string{1: "once", 2: "2 times"} {
		f = applied(t)
		for range n {
			require.False(t, f.updater("1.0.1").Boot())
		}
		require.False(t, f.updater("1.0.0").Boot())
		require.NoFileExists(t, filepath.Join(f.state, pendingFile))
		o = f.outcome()
		require.Equal(t, StateRolledBack, o.State)
		require.Equal(t, "1.0.1 started "+want+" without reaching central; back on 1.0.0", o.Error)
	}

	// An outcome the new binary recorded when it rolled itself back is
	// kept: it says why.
	f = applied(t)
	u := f.updater("1.0.1")
	require.False(t, u.Boot())
	require.True(t, u.FailStart("agent.yaml: unknown key"))
	require.NoError(t, writeAtomic(filepath.Join(f.state, pendingFile), Pending{From: "1.0.0", To: "1.0.1", At: f.clock.Now(), Deadline: f.clock.Now()}))
	require.False(t, f.updater("1.0.0").Boot())
	require.Equal(t, "1.0.1 could not start: agent.yaml: unknown key; rolled back to 1.0.0", f.outcome().Error)
}

func TestBootOtherVersionDropsState(t *testing.T) {
	f := applied(t)
	require.False(t, f.updater("2.0.0").Boot())
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	require.Nil(t, f.outcome())
}

func TestBootIgnoresInvalidState(t *testing.T) {
	f := newFixture(t)
	for _, raw := range []string{"{", `{"from":"1.0.1","to":"1.0.0","at":"2026-01-01T00:00:00Z","deadline":"2026-01-01T00:00:00Z"}`,
		`{"from":"1.0.0","to":"1.0.1","at":"2026-01-01T00:00:00Z","deadline":"2026-01-01T00:00:00Z","x":1}`,
		strings.Repeat(" ", maxStateBytes+1)} {
		require.NoError(t, os.WriteFile(filepath.Join(f.state, pendingFile), []byte(raw), 0o600))
		require.False(t, f.updater("1.0.1").Boot())
		require.NoFileExists(t, filepath.Join(f.state, pendingFile))
		require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	}
}

func TestBootRemovesLeftovers(t *testing.T) {
	f := newFixture(t)
	for _, n := range []string{f.exe + rejectedSuffix, filepath.Join(f.dir, tempPrefix+"123")} {
		require.NoError(t, os.WriteFile(n, []byte("x"), 0o644))
	}
	require.False(t, f.updater("1.0.0").Boot())
	require.NoFileExists(t, f.exe+rejectedSuffix)
	f.noTemps()
	require.FileExists(t, f.exe)
}

func TestApplyWhilePendingIsRefused(t *testing.T) {
	f := applied(t)
	u := f.updater("1.0.1")
	require.False(t, u.Boot())
	f.publish("1.0.2", []byte("new binary 1.0.2"))
	require.ErrorContains(t, u.Apply(context.Background(), "1.0.2"), "waiting for 1.0.1 to reach central")
	require.Equal(t, "new binary 1.0.1", f.read(f.exe))
}

func TestApplyCancelledRecordsNothing(t *testing.T) {
	f := newFixture(t)
	f.publish("1.0.1", []byte("new binary 1.0.1"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, f.updater("1.0.0").Apply(ctx, "1.0.1"))
	require.Nil(t, f.outcome(), "a shutdown is not a failed upgrade")
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
}

// winFS acts out Windows on a real directory: the running executable (one
// path, moved by renames) can be renamed but not removed or replaced.
type winFS struct {
	mu      sync.Mutex
	running string
}

var errInUse = errors.New("The process cannot access the file because it is being used by another process.")

func (w *winFS) Rename(o, n string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n == w.running {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: errInUse}
	}
	if err := os.Rename(o, n); err != nil {
		return err
	}
	if o == w.running {
		w.running = n
	}
	return nil
}

func (w *winFS) Remove(n string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n == w.running {
		return &os.PathError{Op: "remove", Path: n, Err: errInUse}
	}
	return os.Remove(n)
}

func (w *winFS) Link(o, n string) error {
	return &os.LinkError{Op: "link", Old: o, New: n, Err: errors.New("not used on Windows")}
}

// start makes path the running executable (the service manager started
// the binary at path).
func (w *winFS) start(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.running = path
}

func TestWindowsSwapConfirmAndRollback(t *testing.T) {
	f := newFixture(t)
	f.goos = "windows"
	f.exe = filepath.Join(f.dir, "uptight-agent.exe")
	require.NoError(t, os.WriteFile(f.exe, []byte("old binary 1.0.0"), 0o755))
	w := &winFS{running: f.exe}
	f.fs = w

	// The unix rollback (rename over the running exe) cannot work here.
	require.ErrorIs(t, w.Rename(filepath.Join(f.dir, "x"), f.exe), errInUse)

	f.publish("1.0.1", []byte("new binary 1.0.1"))
	require.NoError(t, f.updater("1.0.0").Apply(context.Background(), "1.0.1"))
	require.Len(t, f.probed, 1)
	require.True(t, strings.HasSuffix(f.probed[0], ".exe 1.0.1"), "Windows runs only .exe files: %s", f.probed[0])
	require.Equal(t, "new binary 1.0.1", f.read(f.exe))
	require.Equal(t, "old binary 1.0.0", f.read(f.exe+previousSuffix))
	require.Equal(t, f.exe+previousSuffix, w.running, "the running binary was moved aside")

	// The service manager starts the new binary; it does not reach central.
	w.start(f.exe)
	u := f.updater("1.0.1")
	require.False(t, u.Boot())
	f.clock.Advance(10 * time.Minute)
	require.True(t, u.CheckDeadline())
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	require.Equal(t, "new binary 1.0.1", f.read(f.exe+rejectedSuffix), "the rejected binary is still running")
	require.Equal(t, StateRolledBack, f.outcome().State)

	// The previous binary starts and removes the rejected one.
	w.start(f.exe)
	require.False(t, f.updater("1.0.0").Boot())
	require.NoFileExists(t, f.exe+rejectedSuffix)

	// A second try that succeeds: confirm removes the (no longer running)
	// previous binary.
	f.clock.Advance(2 * time.Hour)
	require.NoError(t, f.updater("1.0.0").Apply(context.Background(), "1.0.1"))
	w.start(f.exe)
	u = f.updater("1.0.1")
	require.False(t, u.Boot())
	u.Confirm()
	require.NoFileExists(t, f.exe+previousSuffix)
	require.Equal(t, "ok", f.outcome().State)
	require.Equal(t, "new binary 1.0.1", f.read(f.exe))
}

func TestWindowsSwapRestoresOnFailure(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "uptight-agent.exe")
	require.NoError(t, os.WriteFile(exe, []byte("old"), 0o755))
	// The new file is missing: its rename fails after exe was moved.
	err := swap(&winFS{running: exe}, true, exe, filepath.Join(dir, "missing"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	b, rerr := os.ReadFile(exe)
	require.NoError(t, rerr)
	require.Equal(t, "old", string(b), "the running binary is put back")
	require.NoFileExists(t, exe+previousSuffix)
}

func TestUnixSwapFallsBackToCopy(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "uptight-agent")
	fresh := filepath.Join(dir, tempPrefix+"1")
	require.NoError(t, os.WriteFile(exe, []byte("old"), 0o750))
	require.NoError(t, os.WriteFile(fresh, []byte("new"), 0o755))
	require.NoError(t, swap(noLinkFS{}, false, exe, fresh))
	b, err := os.ReadFile(exe + previousSuffix)
	require.NoError(t, err)
	require.Equal(t, "old", string(b))
	fi, err := os.Stat(exe + previousSuffix)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o750), fi.Mode().Perm())
	b, err = os.ReadFile(exe)
	require.NoError(t, err)
	require.Equal(t, "new", string(b))
}

// noLinkFS is the real file system on one that cannot hard-link.
type noLinkFS struct{ osFS }

func (noLinkFS) Link(o, n string) error {
	return &os.LinkError{Op: "link", Old: o, New: n, Err: errors.New("operation not supported")}
}

func TestStateFilesArePrivate(t *testing.T) {
	f := applied(t)
	for _, n := range []string{pendingFile} {
		fi, err := os.Stat(filepath.Join(f.state, n))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), n)
	}
	raw, err := os.ReadFile(filepath.Join(f.state, pendingFile))
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	require.ElementsMatch(t, []string{"from", "to", "at", "deadline", "starts"}, keys(m))
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCleanError(t *testing.T) {
	require.Equal(t, "a\tb\nc", cleanError("a\tb\nc\x00\x1b"))
	long := strings.Repeat("€", 1000)
	got := cleanError(long)
	require.LessOrEqual(t, len(got), maxErrorBytes)
	require.True(t, strings.HasPrefix(got, "€"))
}
