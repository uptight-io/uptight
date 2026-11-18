// Command uptight is the Uptight monitoring server and CLI.
package main

import (
	"fmt"
	"os"

	// The alpine runtime image has no zoneinfo; maintenance windows and
	// status pages need IANA zones.
	_ "time/tzdata"
)

// Version is set at build time via -ldflags.
var Version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "version" {
		fmt.Println("uptight " + Version)
		return 0
	}
	if len(args) > 0 {
		switch args[0] {
		case "validate":
			return runValidate(args[1:], os.Stdout, os.Stderr)
		case "test":
			return runTest(args[1:], os.Stdout, os.Stderr)
		case "server":
			return runServer(args[1:], os.Stdout, os.Stderr)
		}
	}
	fmt.Fprintln(os.Stderr, "usage: uptight <command>\n\ncommands:\n  version     print the version\n  validate    validate a config directory\n  test        run one check once\n  server      run the monitoring server")
	return 2
}
