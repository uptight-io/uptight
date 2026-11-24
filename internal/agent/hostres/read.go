package hostres

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// CPUReading is a cumulative CPU counter.
type CPUReading struct {
	Busy, Total uint64  // host: /proc/stat jiffies; cgroup: Busy = usage µs, Total = 0
	CPUs        float64 // CPUs the percentage is of
	Limited     bool    // CPUs is a cgroup quota
}

// MemReading is a memory gauge.
type MemReading struct {
	Used, Total uint64 // bytes; Total is the cgroup limit or MemTotal
	Limited     bool   // Total is a cgroup limit
}

// Sample is one reading. A nil field could not be read; Errs says why
// for a kind's main reading ("read /proc/stat: …").
type Sample struct {
	At       time.Time
	CPU      *CPUReading
	Mem      *MemReading
	OOMKills *uint64           // cumulative
	IOTicks  map[string]uint64 // whole disk -> io_ticks ms; nil when unreadable
	Pressure map[string]uint64 // kind -> some total µs; a kind is absent when unavailable
	Errs     map[string]string // kind -> why its main reading failed
}

// readCapped reads at most limit bytes of the file at path.
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// reader reads files under one mode's root and words read errors with the
// path as seen from inside the root.
type reader struct{ m Mode }

// rel is path shown relative to the root, with a leading "/".
func (r reader) rel(path string) string {
	rel, err := filepath.Rel(r.m.Root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return "/" + filepath.ToSlash(rel)
}

// readErr words a failed read of path: "read /proc/stat: no such file or
// directory".
func (r reader) readErr(path string, err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return "read " + r.rel(path) + ": " + err.Error()
}

func (r reader) proc(name string) string {
	return filepath.Join(r.m.Root, "proc", name)
}

func (r reader) read(path string, limit int64) ([]byte, error) {
	return readCapped(path, limit)
}

// value reads a file holding one unsigned number.
func (r reader) value(path string) (uint64, error) {
	b, err := r.read(path, smallCap)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, errors.New("not a number")
	}
	return n, nil
}

// keyValue reads one "key value" entry of a file; ok false when the file
// or the key is missing.
func (r reader) keyValue(path, key string) (uint64, bool) {
	b, err := r.read(path, smallCap)
	if err != nil {
		return 0, false
	}
	return ParseKeyValue(bytes.NewReader(b), key)
}

// pressure reads a PSI file's some total into s.Pressure[kind]. A missing
// or unreadable file (no PSI, psi=0, EOPNOTSUPP) leaves the kind out.
func (r reader) pressure(s *Sample, kind, path string) bool {
	b, err := r.read(path, smallCap)
	if err != nil {
		return false
	}
	v, err := ParsePressureSomeTotal(bytes.NewReader(b))
	if err != nil {
		return false
	}
	s.Pressure[kind] = v
	return true
}

// procStat parses /proc/stat.
func (r reader) procStat() (busy, total uint64, cpus int, err error) {
	b, err := r.read(r.proc("stat"), bigCap)
	if err != nil {
		return 0, 0, 0, err
	}
	return ParseProcStat(bytes.NewReader(b))
}

// meminfo parses /proc/meminfo.
func (r reader) meminfo() (total, avail uint64, err error) {
	b, err := r.read(r.proc("meminfo"), smallCap)
	if err != nil {
		return 0, 0, err
	}
	return ParseMeminfo(bytes.NewReader(b))
}

// diskstats reads /proc/diskstats into s.IOTicks; false when unreadable.
func (r reader) diskstats(s *Sample) (string, bool) {
	path := r.proc("diskstats")
	b, err := r.read(path, bigCap)
	if err != nil {
		return r.readErr(path, err), false
	}
	s.IOTicks = ParseDiskstats(bytes.NewReader(b))
	return "", true
}

// Read takes one sample under m, stamped at (kept as given, monotonic
// reading included). It never fails: a kind whose main reading fails gets
// an entry in Errs, and a missing optional input (OOM counter, PSI, ZFS
// ARC) is simply left out.
func Read(m Mode, at time.Time) Sample {
	s := Sample{At: at, Pressure: map[string]uint64{}, Errs: map[string]string{}}
	// macOS, Windows and the BSDs have no /proc: the OS is asked, when the
	// real system is read (a test's fixture root reads its files).
	if m.Root == "/" && readNative(&s) {
		return s
	}
	r := reader{m}
	switch m.Kind {
	case ModeCgroup2:
		r.cgroup2(&s)
	case ModeCgroup1:
		r.cgroup1(&s)
	default:
		r.host(&s)
	}
	return s
}

func (r reader) host(s *Sample) {
	if busy, total, cpus, err := r.procStat(); err != nil {
		s.Errs["cpu"] = r.readErr(r.proc("stat"), err)
	} else {
		s.CPU = &CPUReading{Busy: busy, Total: total, CPUs: float64(cpus)}
	}

	if total, avail, err := r.meminfo(); err != nil {
		s.Errs["memory"] = r.readErr(r.proc("meminfo"), err)
	} else {
		// The kernel leaves the ZFS ARC out of MemAvailable, though it
		// shrinks to c_min under pressure.
		if b, err := r.read(filepath.Join(r.m.Root, "proc", "spl", "kstat", "zfs", "arcstats"), smallCap); err == nil {
			if size, cMin, ok := ParseArcstats(bytes.NewReader(b)); ok && size > cMin {
				avail += size - cMin
			}
		}
		avail = min(avail, total)
		s.Mem = &MemReading{Used: total - avail, Total: total}
	}

	if v, ok := r.keyValue(r.proc("vmstat"), "oom_kill"); ok {
		s.OOMKills = new(v)
	}

	if msg, ok := r.diskstats(s); !ok {
		s.Errs["io"] = msg
	}

	for _, k := range agentproto.HostKinds {
		r.pressure(s, k, filepath.Join(r.m.Root, "proc", "pressure", k))
	}
}

// cpuCount is the CPUs a cgroup may use when it has no quota: the cpuset
// count, else the cpuN count of /proc/stat (lxcfs-aware), else the CPUs
// this process may run on.
func (r reader) cpuCount(cpusetFile string) float64 {
	if r.m.CPUSetDir != "" {
		if b, err := r.read(filepath.Join(r.m.CPUSetDir, cpusetFile), smallCap); err == nil {
			if n := ParseCPUList(string(b)); n > 0 {
				return float64(n)
			}
		}
	}
	if _, _, n, err := r.procStat(); err == nil && n > 0 {
		return float64(n)
	}
	return float64(runtime.NumCPU())
}

// cgroupCPU builds a cgroup CPU reading from usage µs and the quota: the
// quota when it is below the CPUs available, else those CPUs.
func (r reader) cgroupCPU(usageUS uint64, quota float64, limited bool, cpusetFile string) *CPUReading {
	n := r.cpuCount(cpusetFile)
	if limited && quota < n {
		return &CPUReading{Busy: usageUS, CPUs: quota, Limited: true}
	}
	return &CPUReading{Busy: usageUS, CPUs: n}
}

// cgroupMem builds a cgroup memory reading: used is usage minus inactive
// file cache (what the OOM killer and docker stats count), and a limit of
// "max" or above MemTotal means MemTotal.
func (r reader) cgroupMem(s *Sample, usage, inactive, limit uint64, unlimited bool) {
	used := uint64(0)
	if usage > inactive {
		used = usage - inactive
	}
	total, _, err := r.meminfo()
	switch {
	case !unlimited && limit > 0 && (err != nil || limit < total):
		s.Mem = &MemReading{Used: used, Total: limit, Limited: true}
	case err == nil:
		s.Mem = &MemReading{Used: used, Total: total}
	default:
		s.Errs["memory"] = r.readErr(r.proc("meminfo"), err)
	}
}

func (r reader) cgroup2(s *Sample) {
	cpuStat := filepath.Join(r.m.CPUDir, "cpu.stat")
	if b, err := r.read(cpuStat, smallCap); err != nil {
		s.Errs["cpu"] = r.readErr(cpuStat, err)
	} else if usage, ok := ParseKeyValue(bytes.NewReader(b), "usage_usec"); !ok {
		s.Errs["cpu"] = r.readErr(cpuStat, errors.New("usage_usec missing"))
	} else {
		var quota float64
		var limited bool
		if b, err := r.read(filepath.Join(r.m.CPUDir, "cpu.max"), smallCap); err == nil {
			quota, limited = ParseCPUMax(string(b))
		}
		s.CPU = r.cgroupCPU(usage, quota, limited, "cpuset.cpus.effective")
	}

	current := filepath.Join(r.m.MemDir, "memory.current")
	if usage, err := r.value(current); err != nil {
		s.Errs["memory"] = r.readErr(current, err)
	} else {
		inactive, _ := r.keyValue(filepath.Join(r.m.MemDir, "memory.stat"), "inactive_file")
		var limit uint64
		unlimited := true
		if b, err := r.read(filepath.Join(r.m.MemDir, "memory.max"), smallCap); err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil {
				limit, unlimited = n, false
			}
		}
		r.cgroupMem(s, usage, inactive, limit, unlimited)
	}

	if v, ok := r.keyValue(filepath.Join(r.m.MemDir, "memory.events"), "oom_kill"); ok {
		s.OOMKills = new(v)
	}

	r.pressure(s, "cpu", filepath.Join(r.m.CPUDir, "cpu.pressure"))
	r.pressure(s, "memory", filepath.Join(r.m.MemDir, "memory.pressure"))
	ioPSI := r.pressure(s, "io", filepath.Join(r.m.CPUDir, "io.pressure"))

	// /proc/diskstats shows the host's disks here; it is optional when the
	// cgroup's own io pressure is readable.
	if msg, ok := r.diskstats(s); !ok && !ioPSI {
		s.Errs["io"] = msg
	}
}

func (r reader) cgroup1(s *Sample) {
	usageFile := filepath.Join(r.m.CPUDir, "cpuacct.usage")
	if ns, err := r.value(usageFile); err != nil {
		s.Errs["cpu"] = r.readErr(usageFile, err)
	} else {
		var quota float64
		var limited bool
		q, err1 := r.signed(filepath.Join(r.m.CPUDir, "cpu.cfs_quota_us"))
		p, err2 := r.signed(filepath.Join(r.m.CPUDir, "cpu.cfs_period_us"))
		if err1 == nil && err2 == nil {
			quota, limited = quotaCPUs(q, p)
		}
		s.CPU = r.cgroupCPU(ns/1000, quota, limited, "cpuset.cpus")
	}

	usageFile = filepath.Join(r.m.MemDir, "memory.usage_in_bytes")
	if usage, err := r.value(usageFile); err != nil {
		s.Errs["memory"] = r.readErr(usageFile, err)
	} else {
		stat := filepath.Join(r.m.MemDir, "memory.stat")
		inactive, ok := r.keyValue(stat, "total_inactive_file")
		if !ok {
			inactive, _ = r.keyValue(stat, "inactive_file")
		}
		limit, err := r.value(filepath.Join(r.m.MemDir, "memory.limit_in_bytes"))
		r.cgroupMem(s, usage, inactive, limit, err != nil)
	}

	if v, ok := r.keyValue(filepath.Join(r.m.MemDir, "memory.oom_control"), "oom_kill"); ok {
		s.OOMKills = new(v)
	}

	// cgroup v1 has no pressure files.
	if msg, ok := r.diskstats(s); !ok {
		s.Errs["io"] = msg
	}
}

// signed reads a file holding one signed number.
func (r reader) signed(path string) (int64, error) {
	b, err := r.read(path, smallCap)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}

// Inventory is the host resource items of a sample, in HostKinds order. A
// kind is listed only when its main source was read: cpu and memory their
// reading; io a whole disk in diskstats or, in a container, the cgroup's io
// pressure. Items carry no numbers, so the inventory hash only changes
// when a source does.
func Inventory(s Sample, m Mode) []agentproto.InventoryItem {
	var out []agentproto.InventoryItem
	add := func(kind string) {
		out = append(out, agentproto.InventoryItem{Kind: kind, Identity: kind, Display: kind, State: "measured", Description: m.Source()})
	}
	if s.CPU != nil && s.Errs["cpu"] == "" {
		add("cpu")
	}
	if s.Mem != nil && s.Errs["memory"] == "" {
		add("memory")
	}
	_, ioPSI := s.Pressure["io"]
	if s.Errs["io"] == "" && (len(s.IOTicks) > 0 || (m.Kind != ModeHost && ioPSI)) {
		add("io")
	}
	return out
}
