//go:build linux

package selfupdate

import "os"

// Supervised reports whether systemd runs the agent as a service: systemd
// sets INVOCATION_ID for every unit it starts, and the agent's units
// restart it after ExitRestart (Restart=always; only 78 is excluded).
func Supervised() bool { return os.Getenv("INVOCATION_ID") != "" }
