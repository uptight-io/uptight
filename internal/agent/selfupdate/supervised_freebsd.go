//go:build freebsd

package selfupdate

import (
	"os"

	"github.com/shirou/gopsutil/v4/process"
)

// Supervised reports whether daemon(8) runs the agent: the rc.d script
// starts it under `daemon -r`, which starts it again after any exit.
func Supervised() bool {
	p, err := process.NewProcess(int32(os.Getppid()))
	if err != nil {
		return false
	}
	name, err := p.Name()
	return err == nil && name == "daemon"
}
