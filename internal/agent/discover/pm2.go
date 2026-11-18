package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/brandonmc21/uptight/internal/agent/rootsafe"
	"github.com/brandonmc21/uptight/internal/agentproto"
)

// PM2Daemon is a running pm2 God Daemon.
type PM2Daemon struct {
	PID, UID, GID int
	Home          string // PM2_HOME
	PM2Path       string
	NodePath      string // the daemon's exe
}

// pm2Title matches a God Daemon's process title. The title can be cut short
// (a long PM2_HOME overflows the original argv area), so the closing paren is
// not required to recognise one.
var pm2Title = regexp.MustCompile(`^PM2 v[^:]+: God Daemon`)

// pm2Cmdline is a complete title, whose group is PM2_HOME.
var pm2Cmdline = regexp.MustCompile(`^PM2 v[^:]+: God Daemon \((.+)\)$`)

// PM2DaemonPIDs returns the PID of every process whose cmdline is a pm2 God
// Daemon, including daemons FindPM2Daemons skips, so their node children are
// excluded from the process scan.
func PM2DaemonPIDs(procs []Process) map[int]bool {
	pids := map[int]bool{}
	for _, p := range procs {
		if pm2Title.MatchString(p.Cmdline) {
			pids[p.PID] = true
		}
	}
	return pids
}

// SkippedPM2 is a pm2 daemon FindPM2Daemons will not query, and why.
type SkippedPM2 struct {
	PID    int
	Home   string // "" when it could not be determined
	Reason string
}

// pm2Home returns the daemon's PM2_HOME: from a complete title, else from
// its environment (PM2_HOME, then $HOME/.pm2).
func pm2Home(p Process, environ func(pid int) (map[string]string, error)) string {
	if m := pm2Cmdline.FindStringSubmatch(p.Cmdline); m != nil {
		return m[1]
	}
	if environ == nil {
		return ""
	}
	env, err := environ(p.PID)
	if err != nil {
		return ""
	}
	if h := env["PM2_HOME"]; h != "" {
		return h
	}
	if h := env["HOME"]; h != "" {
		return filepath.Join(h, ".pm2")
	}
	return ""
}

// FindPM2Daemons returns the pm2 daemons among procs that can safely be asked
// for their app list, and the daemons it skips with the reason. environ reads
// a process's environment; it may be nil.
func FindPM2Daemons(procs []Process, environ func(pid int) (map[string]string, error), lookPath func(string) (string, error)) ([]PM2Daemon, []SkippedPM2) {
	var out []PM2Daemon
	var skipped []SkippedPM2
	for _, p := range procs {
		if !pm2Title.MatchString(p.Cmdline) {
			continue
		}
		d := PM2Daemon{PID: p.PID, UID: p.UID, GID: p.GID, Home: pm2Home(p, environ), NodePath: p.Exe}
		skip := func(reason string) { skipped = append(skipped, SkippedPM2{PID: p.PID, Home: d.Home, Reason: reason}) }
		if d.Home == "" {
			skip("cannot determine PM2_HOME")
			continue
		}
		if p.Exe == "" {
			// pm2 would run with PATH "." and an unknown node.
			skip("daemon exe unreadable")
			continue
		}
		beside := filepath.Join(filepath.Dir(p.Exe), "pm2")
		if _, err := os.Stat(beside); err == nil {
			d.PM2Path = beside
		}
		if d.PM2Path == "" {
			path, err := lookPath("pm2")
			if err != nil {
				skip("no pm2 binary found")
				continue
			}
			d.PM2Path = path
		}
		if d.UID == 0 {
			if reason := rootPM2Unsafe(d); reason != "" {
				skip(reason)
				continue
			}
		}
		out = append(out, d)
	}
	return out, skipped
}

// rootPM2Unsafe returns why a root pm2 daemon must not be queried, or "".
// Everything pm2 jlist executes or reads as root must be root-owned and not
// group- or world-writable: the pm2 entry point and its symlink target, the
// pm2 package, node and its directory, and PM2_HOME.
func rootPM2Unsafe(d PM2Daemon) string {
	pm2Real, err := filepath.EvalSymlinks(d.PM2Path)
	if err != nil {
		return "cannot resolve " + d.PM2Path
	}
	nodeReal, err := filepath.EvalSymlinks(d.NodePath)
	if err != nil {
		return "cannot resolve " + d.NodePath
	}
	bad := rootsafe.Unsafe(d.PM2Path, pm2Real, filepath.Dir(pm2Real), pm2Package(pm2Real),
		nodeReal, filepath.Dir(d.NodePath), filepath.Dir(nodeReal), d.Home)
	if bad == "" {
		return ""
	}
	return bad + " is not root-owned or is group/world-writable"
}

// pm2Package returns the pm2 package directory holding pm2Real
// (.../node_modules/pm2), or the grandparent of pm2Real when there is none.
func pm2Package(pm2Real string) string {
	for dir := filepath.Dir(pm2Real); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if filepath.Base(dir) == "pm2" && filepath.Base(filepath.Dir(dir)) == "node_modules" {
			return dir
		}
	}
	return filepath.Dir(filepath.Dir(pm2Real))
}

// PM2App is one pm2 app name with all its instances.
type PM2App struct {
	Name      string
	Instances int
	Online    int
	Restarts  int
	Statuses  []string
	User      string
}

// pm2Ready reports whether d's PM2_HOME belongs to the live daemon: rpc.sock
// is a socket and pm2.pid names d.PID. pm2 jlist against any other home would
// start a new daemon. The agent runs as root, so it can look as d's user.
func pm2Ready(d PM2Daemon) error {
	notReady := fmt.Errorf("pm2 daemon %d not ready (rpc.sock/pm2.pid mismatch)", d.PID)
	fi, err := os.Lstat(filepath.Join(d.Home, "rpc.sock"))
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return notReady
	}
	raw, err := readSmallRegular(filepath.Join(d.Home, "pm2.pid"), 32)
	if err != nil {
		return notReady
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err != nil || pid != d.PID {
		return notReady
	}
	return nil
}

// readSmallRegular reads at most max bytes from path, which must be a regular
// file. PM2_HOME can be chosen by any local user and the agent runs as root,
// so it never follows a symlink (O_NOFOLLOW), never blocks on a FIFO
// (O_NONBLOCK, then a regular-file check) and never reads without bound.
func readSmallRegular(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// PM2Apps runs pm2 jlist as the daemon's user and groups the result by name.
// It refuses a daemon whose PM2_HOME does not match it (see pm2Ready).
func PM2Apps(ctx context.Context, r Runner, d PM2Daemon) ([]PM2App, error) {
	if err := pm2Ready(d); err != nil {
		return nil, err
	}
	out, err := r.Run(ctx, Cmd{
		Name: d.PM2Path, Args: []string{"jlist"}, UID: d.UID, GID: d.GID,
		Env: []string{
			"PM2_HOME=" + d.Home,
			"HOME=" + filepath.Dir(d.Home),
			"PATH=" + filepath.Dir(d.NodePath) + ":" + filepath.Dir(d.PM2Path) + ":/usr/local/bin:/usr/bin:/bin",
		},
	})
	if err != nil {
		return nil, err
	}
	s := string(out)
	if strings.Contains(s, "Spawning PM2 daemon") {
		slog.Error("pm2 jlist spawned a new pm2 daemon", "pm2_home", d.Home, "pid", d.PID)
		return nil, errors.New("pm2 jlist spawned a new daemon")
	}
	// The JSON is the last line that starts with "["; pm2 may print
	// "[PM2][WARN] ..." lines before it.
	i := strings.LastIndex(s, "\n[") + 1
	j := strings.LastIndexByte(s, ']')
	if !strings.HasPrefix(s[i:], "[") || j < i {
		return nil, errors.New("pm2 jlist: no JSON array in output")
	}
	var raw []struct {
		Name   string `json:"name"`
		PM2Env struct {
			Status      string `json:"status"`
			RestartTime int    `json:"restart_time"`
		} `json:"pm2_env"`
	}
	if err := json.Unmarshal([]byte(s[i:j+1]), &raw); err != nil {
		return nil, fmt.Errorf("pm2 jlist: %w", err)
	}
	byName := map[string]*PM2App{}
	seen := map[string]map[string]bool{}
	for _, e := range raw {
		a := byName[e.Name]
		if a == nil {
			a = &PM2App{Name: e.Name}
			byName[e.Name] = a
			seen[e.Name] = map[string]bool{}
		}
		a.Instances++
		if e.PM2Env.Status == "online" {
			a.Online++
		}
		a.Restarts += e.PM2Env.RestartTime
		seen[e.Name][e.PM2Env.Status] = true
	}
	apps := make([]PM2App, 0, len(byName))
	for name, a := range byName {
		for st := range seen[name] {
			a.Statuses = append(a.Statuses, st)
		}
		sort.Strings(a.Statuses)
		apps = append(apps, *a)
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Name < apps[j].Name })
	return apps, nil
}

// PM2Inventory turns apps into inventory items.
func PM2Inventory(apps []PM2App) []agentproto.InventoryItem {
	items := make([]agentproto.InventoryItem, 0, len(apps))
	for _, a := range apps {
		state := "online"
		if a.Online != a.Instances {
			state = fmt.Sprintf("%d/%d online", a.Online, a.Instances)
		}
		items = append(items, agentproto.InventoryItem{
			Kind: "pm2", Identity: a.Name, Display: a.Name, User: a.User,
			State: state, Description: fmt.Sprintf("%d restarts", a.Restarts),
		})
	}
	return items
}
