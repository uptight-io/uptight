// Package discover finds the processes and units an agent can watch.
package discover

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// Process is one /proc/<pid> entry.
type Process struct {
	PID, PPID               int
	Comm, Exe, Cwd, Cmdline string
	Args                    []string
	UID, GID                int
	StartedAt               time.Time
	HasTTY                  bool
	// Root is the directory the process's own paths (Exe, Cwd) resolve
	// under: /proc/<pid>/root when read from /proc, so a containerised
	// process's files are found in its own filesystem; "" when they
	// resolve under the agent's root (the native listing of other OSes).
	Root string
}

// ProcFS reads a /proc tree.
type ProcFS struct {
	Root       string // "/proc"
	BootTime   func() (time.Time, error)
	ClockTicks int64 // 100
}

func (f ProcFS) root() string {
	if f.Root == "" {
		return "/proc"
	}
	return f.Root
}

func (f ProcFS) ticks() int64 {
	if f.ClockTicks <= 0 {
		return 100
	}
	return f.ClockTicks
}

func (f ProcFS) boot() (time.Time, error) {
	if f.BootTime != nil {
		return f.BootTime()
	}
	file, err := os.Open(filepath.Join(f.root(), "stat"))
	if err != nil {
		return time.Time{}, err
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return time.Time{}, err
			}
			return time.Unix(n, 0), nil
		}
	}
	return time.Time{}, errors.New("btime not found in stat")
}

// List returns every readable process. Processes that vanish mid-read are
// skipped.
func (f ProcFS) List() ([]Process, error) {
	// macOS, Windows and the BSDs have no /proc: the OS lists processes.
	// A test's own Root always reads its fixture tree.
	if f.Root == "" || f.Root == "/proc" {
		if ps, native, err := listNative(); native {
			return ps, err
		}
	}
	boot, err := f.boot()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(f.root())
	if err != nil {
		return nil, err
	}
	var out []Process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		if p, ok := f.read(pid, boot); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f ProcFS) read(pid int, boot time.Time) (Process, bool) {
	dir := filepath.Join(f.root(), strconv.Itoa(pid))
	statRaw, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Process{}, false
	}
	cmdRaw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return Process{}, false
	}
	stat := string(statRaw)
	open, closeIdx := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
	if open < 0 || closeIdx < open {
		return Process{}, false
	}
	rest := strings.Fields(stat[closeIdx+1:])
	if len(rest) < 20 {
		return Process{}, false
	}
	ppid, err1 := strconv.Atoi(rest[1])
	tty, err2 := strconv.Atoi(rest[4])
	start, err3 := strconv.ParseInt(rest[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return Process{}, false
	}
	p := Process{
		PID:       pid,
		PPID:      ppid,
		Comm:      stat[open+1 : closeIdx],
		HasTTY:    tty != 0,
		StartedAt: boot.Add(time.Duration(start) * time.Second / time.Duration(f.ticks())),
		Root:      filepath.Join(dir, "root"),
	}
	// After an in-place upgrade of the runtime (or a deploy that replaced the
	// working directory) the links end in " (deleted)"; the process is the same.
	exe, _ := os.Readlink(filepath.Join(dir, "exe"))
	cwd, _ := os.Readlink(filepath.Join(dir, "cwd"))
	p.Exe = strings.TrimSuffix(exe, " (deleted)")
	p.Cwd = strings.TrimSuffix(cwd, " (deleted)")
	cmd := strings.TrimRight(string(cmdRaw), "\x00")
	if cmd != "" {
		p.Args = strings.Split(cmd, "\x00")
	}
	p.Cmdline = strings.Join(p.Args, " ")
	if st, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		for _, line := range strings.Split(string(st), "\n") {
			if v, ok := strings.CutPrefix(line, "Uid:"); ok {
				p.UID = firstInt(v)
			} else if v, ok := strings.CutPrefix(line, "Gid:"); ok {
				p.GID = firstInt(v)
			}
		}
	}
	return p, true
}

// Environ returns the environment of process pid.
func (f ProcFS) Environ(pid int) (map[string]string, error) {
	if f.Root == "" || f.Root == "/proc" {
		if env, native, err := environNative(pid); native {
			return env, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(f.root(), strconv.Itoa(pid), "environ"))
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for _, kv := range strings.Split(string(raw), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			env[k] = v
		}
	}
	return env, nil
}

func firstInt(s string) int {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}

var jarVersion = regexp.MustCompile(`-\d+(\.\d+)*([.-][A-Za-z0-9]+)*\.jar$`)

// javaValueOpts are java launcher options whose value is the next argument.
var javaValueOpts = map[string]bool{
	"-cp": true, "-classpath": true, "--class-path": true, "-p": true, "--module-path": true,
	"--add-opens": true, "--add-exports": true, "--add-reads": true, "--add-modules": true,
	"--limit-modules": true, "--patch-module": true, "--upgrade-module-path": true,
	"--enable-native-access": true,
}

// nodeValueOpts are node options whose value is the next argument unless it
// is given with "=".
var nodeValueOpts = map[string]bool{
	"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true,
	"--env-file": true, "--title": true, "--inspect-port": true, "-C": true, "--conditions": true,
}

// JavaIdentity returns a stable identity for a java command line (args[0] is
// the java executable).
func JavaIdentity(args []string) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-jar":
			if i+1 >= len(args) {
				return "", false
			}
			return jarVersion.ReplaceAllString(filepath.Base(args[i+1]), ".jar"), true
		case a == "-m" || a == "--module":
			if i+1 >= len(args) {
				return "", false
			}
			return args[i+1], true
		case javaValueOpts[a]:
			i++ // skip the option's value
		case strings.HasPrefix(a, "-"):
		default:
			return a, true
		}
	}
	return "", false
}

var releaseDir = regexp.MustCompile(`/releases/[^/]+/`)

// nodeName reports whether name is node or nodejs, or node.exe in any case
// (Windows).
func nodeName(name string) bool {
	if name == "node" || name == "nodejs" {
		return true
	}
	return strings.EqualFold(name, "node.exe")
}

// winAbs reports whether p is an absolute Windows path: C:\x, C:/x or a
// \\server\share UNC path.
func winAbs(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(p[0] >= 'a' && p[0] <= 'z' || p[0] >= 'A' && p[0] <= 'Z')
}

// NodeIdentity returns the absolute, release-normalised script path of a node
// process (args[0] is the node executable). Windows paths are written with
// forward slashes (C:/app/server.js) so they clean and compare like the rest.
func NodeIdentity(p Process) (string, bool) {
	for i := 1; i < len(p.Args); i++ {
		a := p.Args[i]
		switch a {
		case "-e", "--eval", "-p", "--print":
			return "", false
		}
		if nodeValueOpts[a] {
			i++ // skip the option's value ("--require=x" carries it inline)
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		unc := strings.HasPrefix(a, `\\`)
		switch {
		case winAbs(a):
			a = strings.ReplaceAll(a, `\`, "/")
		case path.IsAbs(a):
		case winAbs(p.Cwd):
			a = strings.ReplaceAll(p.Cwd, `\`, "/") + "/" + strings.ReplaceAll(a, `\`, "/")
		default:
			a = path.Join(p.Cwd, a)
		}
		a = path.Clean(a)
		if unc {
			a = "/" + a // Clean keeps one of a UNC path's two leading slashes
		}
		return releaseDir.ReplaceAllString(a, "/current/"), true
	}
	return "", false
}

// batchParents are the comms of schedulers and CI runners whose descendants
// are jobs, not services.
var batchParents = map[string]bool{
	"cron": true, "crond": true, "anacron": true, "atd": true,
	"gitlab-runner": true, "Runner.Worker": true, "Runner.Listener": true, "buildkite-agent": true,
}

// jenkinsAgentJars are the java identities of Jenkins agents; their
// descendants are builds.
var jenkinsAgentJars = map[string]bool{"agent.jar": true, "remoting.jar": true}

// maxAncestorHops bounds the walk up the process tree.
const maxAncestorHops = 32

// isJava reports whether p runs a java launcher: java, or on Windows
// java.exe or javaw.exe (the native listing names a Windows process by its
// file name, .exe included).
func isJava(p Process) bool {
	return javaName(exeBase(p.Exe)) || javaName(p.Comm)
}

// javaName reports whether name is java, or java.exe or javaw.exe in any
// case.
func javaName(name string) bool {
	if name == "java" {
		return true
	}
	n := strings.ToLower(name)
	return n == "java.exe" || n == "javaw.exe"
}

// exeBase is the file name of exe, whether its separators are / or \.
func exeBase(exe string) string {
	if i := strings.LastIndexAny(exe, `/\`); i >= 0 {
		return exe[i+1:]
	}
	return exe
}

// Scanner turns a /proc scan into inventory items and watchable processes.
type Scanner struct {
	FS          ProcFS
	LongRunning time.Duration
	Now         func() time.Time
	PM2Daemons  map[int]bool // filled by pm2 discovery
	PasswdPath  string       // "/etc/passwd"
}

// Scan returns inventory items (long-running, non-interactive, not below a
// scheduler or CI runner) and every Java/Node process with an identity keyed
// "kind|identity", except build-tool daemons, which are inventoried with State
// ignored-builtin and never returned as watchable.
func (s Scanner) Scan() (items []agentproto.InventoryItem, procs map[string][]Process, err error) {
	all, err := s.FS.List()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	byPID := make(map[int]Process, len(all))
	for _, p := range all {
		byPID[p.PID] = p
	}
	underPM2 := func(p Process) bool {
		for seen := 0; seen < len(byPID)+1; seen++ {
			if s.PM2Daemons[p.PID] {
				return true
			}
			parent, ok := byPID[p.PPID]
			if !ok || p.PPID == p.PID {
				return false
			}
			p = parent
		}
		return false
	}
	// underBatch reports whether an ancestor (below PID 1) is a scheduler, a
	// CI runner or a Jenkins agent.
	underBatch := func(p Process) bool {
		for hops := 0; hops < maxAncestorHops; hops++ {
			if p.PPID <= 1 || p.PPID == p.PID {
				return false
			}
			parent, ok := byPID[p.PPID]
			if !ok {
				return false
			}
			if batchParents[parent.Comm] {
				return true
			}
			if isJava(parent) {
				if id, ok := JavaIdentity(parent.Args); ok && jenkinsAgentJars[id] {
					return true
				}
			}
			p = parent
		}
		return false
	}

	procs = map[string][]Process{}
	passing := map[string][]Process{}
	for _, p := range all {
		kind, id := "", ""
		var ok bool
		switch base := filepath.Base(p.Exe); {
		case isJava(p):
			kind = "java"
			id, ok = JavaIdentity(p.Args)
		case nodeName(base) || nodeName(exeBase(p.Exe)):
			kind = "node"
			if underPM2(p) {
				continue
			}
			id, ok = NodeIdentity(p)
		}
		if !ok {
			continue
		}
		key := kind + "|" + id
		if !(kind == "java" && agentproto.IsBuiltinIgnoredJava(id)) {
			procs[key] = append(procs[key], p)
		}
		if underBatch(p) {
			continue
		}
		if p.HasTTY || now().Sub(p.StartedAt) < s.LongRunning {
			continue
		}
		passing[key] = append(passing[key], p)
	}

	users := loadPasswd(s.PasswdPath)
	keys := make([]string, 0, len(passing))
	for k := range passing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ps := passing[k]
		sort.Slice(ps, func(i, j int) bool { return ps[i].PID < ps[j].PID })
		kind, id, _ := strings.Cut(k, "|")
		pids := make([]string, len(ps))
		for i, p := range ps {
			pids[i] = strconv.Itoa(p.PID)
		}
		user, ok := users[ps[0].UID]
		if !ok {
			user = strconv.Itoa(ps[0].UID)
		}
		state := "running"
		if kind == "java" && agentproto.IsBuiltinIgnoredJava(id) {
			state = agentproto.StateIgnoredBuiltin
		}
		it := agentproto.InventoryItem{
			Kind: kind, Identity: id, Display: id, User: user, State: state,
			Description: fmt.Sprintf("pid %s", strings.Join(pids, " ")),
		}
		if kind == "java" {
			// The lowest PID speaks for the identity: processes of one
			// identity on different runtimes are rare.
			rt := javaRuntimeOf(ps[0])
			it.Vendor, it.Version, it.VendorSource = rt.Vendor, rt.Version, rt.Source
		}
		items = append(items, it)
	}
	return items, procs, nil
}

func loadPasswd(file string) map[int]string {
	m := map[int]string{}
	if file == "" {
		return m
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			if _, dup := m[uid]; !dup {
				m[uid] = f[0]
			}
		}
	}
	return m
}
