package hostres

import (
	"bufio"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

const (
	// bigCap is the read cap of /proc/stat and /proc/diskstats, which grow
	// with CPUs, IRQs and devices.
	bigCap = 1 << 20
	// smallCap is the read cap of every other file.
	smallCap = 64 << 10
)

// scanner is a line scanner whose token limit is the file's read cap.
func scanner(r io.Reader, limit int) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), limit)
	return sc
}

// ParseProcStat reads the aggregate "cpu " line of /proc/stat: busy and
// total jiffies (total = user+nice+system+idle+iowait+irq+softirq+steal;
// guest time is already inside user and nice; busy = total-idle-iowait),
// and the count of cpuN lines. It stops at the first line that does not
// start with "cpu".
func ParseProcStat(r io.Reader) (busy, total uint64, cpus int, err error) {
	sc := scanner(r, bigCap)
	found := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu") {
			break
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] != "cpu" {
			if _, aerr := strconv.Atoi(strings.TrimPrefix(f[0], "cpu")); aerr == nil {
				cpus++
			}
			continue
		}
		if len(f) < 9 {
			return 0, 0, 0, errors.New("cpu line has fewer than 8 fields")
		}
		var v [8]uint64
		for i := range v {
			n, perr := strconv.ParseUint(f[i+1], 10, 64)
			if perr != nil {
				return 0, 0, 0, errors.New("cpu line has a non-numeric field")
			}
			v[i] = n
		}
		for _, n := range v {
			total += n
		}
		idle := v[3] + v[4]
		if idle <= total {
			busy = total - idle
		}
		found = true
	}
	if !found {
		if err := sc.Err(); err != nil {
			return 0, 0, 0, err
		}
		return 0, 0, 0, errors.New("no cpu line")
	}
	return busy, total, cpus, nil
}

// ParseMeminfo reads MemTotal and MemAvailable from /proc/meminfo, in bytes.
func ParseMeminfo(r io.Reader) (total, available uint64, err error) {
	sc := scanner(r, smallCap)
	var haveTotal, haveAvail bool
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		var dst *uint64
		switch f[0] {
		case "MemTotal:":
			dst, haveTotal = &total, true
		case "MemAvailable:":
			dst, haveAvail = &available, true
		default:
			continue
		}
		n, perr := strconv.ParseUint(f[1], 10, 64)
		if perr != nil {
			return 0, 0, errors.New(strings.TrimSuffix(f[0], ":") + " is not a number")
		}
		if len(f) >= 3 && f[2] == "kB" {
			n = mulSat(n, 1024)
		}
		*dst = n
	}
	switch {
	case !haveTotal:
		return 0, 0, errors.New("MemTotal missing")
	case !haveAvail:
		return 0, 0, errors.New("MemAvailable missing")
	}
	return total, available, nil
}

// ParseKeyValue returns the value of the first "key value" line.
func ParseKeyValue(r io.Reader, key string) (uint64, bool) {
	sc := scanner(r, smallCap)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != key {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// skippedDisk reports whether a diskstats name is a virtual or removable
// device that is never measured.
func skippedDisk(name string) bool {
	for _, p := range []string{"loop", "ram", "zram", "sr", "fd"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// isPartition reports whether name is a partition of another listed name,
// by the kernel's own partition naming: P + digits when P ends in a
// non-digit (sda1, xvda2), or P + "p" + digits when P ends in a digit
// (nvme0n1p2, mmcblk0p1, md127p1). So dm-10 is not a partition of dm-1.
func isPartition(name string, names map[string]bool) bool {
	i := len(name)
	for i > 0 && isDigit(name[i-1]) {
		i--
	}
	if i == len(name) || i == 0 {
		return false
	}
	prefix := name[:i]
	if !isDigit(prefix[len(prefix)-1]) && names[prefix] {
		return true
	}
	if p, ok := strings.CutSuffix(prefix, "p"); ok && p != "" && isDigit(p[len(p)-1]) && names[p] {
		return true
	}
	return false
}

// ParseDiskstats maps each whole disk in /proc/diskstats to its io_ticks
// (field 13, ms spent doing I/O). Loop, RAM, zram, optical and floppy
// devices and partitions are left out. At most MaxDevices are kept, the
// lexically first. The result is never nil.
func ParseDiskstats(r io.Reader) map[string]uint64 {
	sc := scanner(r, bigCap)
	ticks := map[string]uint64{}
	listed := map[string]bool{}
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		name := strings.Clone(f[2])
		listed[name] = true
		if len(f) < 14 || skippedDisk(name) {
			continue
		}
		n, err := strconv.ParseUint(f[12], 10, 64)
		if err != nil {
			continue
		}
		ticks[name] = n
	}
	var keep []string
	for name := range ticks {
		if isPartition(name, listed) {
			delete(ticks, name)
			continue
		}
		keep = append(keep, name)
	}
	if len(keep) > MaxDevices {
		slices.Sort(keep)
		for _, name := range keep[MaxDevices:] {
			delete(ticks, name)
		}
	}
	return ticks
}

// ParsePressureSomeTotal returns the total= (µs stalled) of a PSI file's
// "some" line.
func ParsePressureSomeTotal(r io.Reader) (uint64, error) {
	sc := scanner(r, smallCap)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || f[0] != "some" {
			continue
		}
		for _, kv := range f[1:] {
			if v, ok := strings.CutPrefix(kv, "total="); ok {
				return strconv.ParseUint(v, 10, 64)
			}
		}
		return 0, errors.New("no total in the some line")
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("no some line")
}

// ParseArcstats returns the ZFS ARC's size and c_min (bytes) from
// /proc/spl/kstat/zfs/arcstats; ok only when both are found.
func ParseArcstats(r io.Reader) (size, cMin uint64, ok bool) {
	sc := scanner(r, smallCap)
	var haveSize, haveMin bool
	for line := 0; sc.Scan(); line++ {
		if line < 2 {
			continue // the kstat header and the column names
		}
		f := strings.Fields(sc.Text())
		if len(f) != 3 {
			continue
		}
		var dst *uint64
		switch f[0] {
		case "size":
			dst, haveSize = &size, true
		case "c_min":
			dst, haveMin = &cMin, true
		default:
			continue
		}
		n, err := strconv.ParseUint(f[2], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		*dst = n
	}
	if !haveSize || !haveMin {
		return 0, 0, false
	}
	return size, cMin, true
}

// ParseCPUMax reads a cgroup v2 cpu.max ("quota period"): the quota in
// CPUs and whether there is one. "max …" and anything unreadable are no
// quota.
func ParseCPUMax(s string) (cpus float64, limited bool) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return 0, false
	}
	q, err1 := strconv.ParseInt(f[0], 10, 64)
	p, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return quotaCPUs(q, p)
}

// quotaCPUs is quota/period in CPUs; no quota when either is not positive.
func quotaCPUs(quota, period int64) (float64, bool) {
	if quota <= 0 || period <= 0 {
		return 0, false
	}
	return float64(quota) / float64(period), true
}

// ParseCPUList counts the CPUs of a cpuset list such as "0-3,8"; 0 when it
// is empty or malformed.
func ParseCPUList(s string) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	n := 0
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 0 {
			return 0
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return 0
			}
		}
		n += b - a + 1
	}
	return n
}

// mulSat is a*b, saturated at the largest uint64.
func mulSat(a, b uint64) uint64 {
	if a != 0 && b > math.MaxUint64/a {
		return math.MaxUint64
	}
	return a * b
}
