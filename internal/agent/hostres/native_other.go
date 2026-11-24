//go:build !linux

package hostres

import (
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

// NativeMode reports whether host measurements come from readNative: on
// macOS, Windows and the BSDs there is no /proc, so the agent asks the OS.
const NativeMode = true

// readNative fills s's cpu, memory and io readings from the OS (gopsutil),
// in the same units the /proc reader uses, so evaluation is the same on
// every platform:
//   - cpu: busy and total time in hundredths of a second (jiffies), summed
//     over every CPU;
//   - memory: used = total - available;
//   - io: per whole disk, milliseconds spent doing I/O. Where the OS has
//     no such counter (macOS), read + write time stands in; it can pass
//     100% with parallel I/O and evaluation caps it.
//
// Pressure (PSI) and OOM kills are Linux only and stay unset.
func readNative(s *Sample) bool {
	if ts, err := cpu.Times(false); err != nil || len(ts) == 0 {
		s.Errs["cpu"] = "read cpu times: " + errText(err)
	} else {
		t := ts[0]
		idle := t.Idle + t.Iowait
		busy := t.User + t.Nice + t.System + t.Irq + t.Softirq + t.Steal
		s.CPU = &CPUReading{Busy: jiffies(busy), Total: jiffies(busy + idle), CPUs: float64(runtime.NumCPU())}
	}
	if vm, err := mem.VirtualMemory(); err != nil || vm.Total == 0 {
		s.Errs["memory"] = "read memory: " + errText(err)
	} else {
		used := vm.Total - min(vm.Available, vm.Total)
		s.Mem = &MemReading{Used: used, Total: vm.Total}
	}
	if io, err := disk.IOCounters(); err != nil {
		s.Errs["io"] = "read disk io: " + errText(err)
	} else {
		s.IOTicks = map[string]uint64{}
		for name, c := range io {
			if !wholeDisk(name) {
				continue
			}
			ticks := c.IoTime
			if ticks == 0 {
				ticks = c.ReadTime + c.WriteTime
			}
			s.IOTicks[name] = ticks
		}
	}
	return true
}

// jiffies turns seconds into hundredths of a second.
func jiffies(sec float64) uint64 {
	if sec <= 0 {
		return 0
	}
	return uint64(sec * 100)
}

// wholeDisk reports whether a disk io counter is a whole disk rather than a
// partition: macOS names whole disks disk0, disk1 and partitions disk0s1.
// Windows reports volumes (C:) and FreeBSD devices (ada0), all kept.
func wholeDisk(name string) bool {
	if runtime.GOOS == "darwin" {
		return strings.HasPrefix(name, "disk") && !strings.Contains(strings.TrimPrefix(name, "disk"), "s")
	}
	return true
}

func errText(err error) string {
	if err == nil {
		return "no reading"
	}
	return err.Error()
}
