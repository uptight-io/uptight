//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/brandonmc21/uptight/internal/agent"
	"github.com/brandonmc21/uptight/internal/agent/selfupdate"
)

// serviceName is the Windows service's name; serviceDisplay what the
// Services console shows.
const (
	serviceName    = "uptight-agent"
	serviceDisplay = "Uptight agent"
	serviceDesc    = "Uptight monitoring agent: checks this host and reports to Uptight central."
)

// withStopContext runs fn as the Windows service when the service manager
// started the process, with a context that ends on Stop or Shutdown, and
// reports fn's exit code to it (78, a config error, stops the service
// without a restart). Run from a console, the context ends on Ctrl+C.
func withStopContext(fn func(context.Context) int) int {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return fn(ctx)
	}
	h := &winService{run: fn}
	if err := svc.Run(serviceName, h); err != nil {
		return 1
	}
	return h.code
}

// winService is the svc.Handler running the agent.
type winService struct {
	run  func(context.Context) int
	code int
}

func (h *winService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-done:
			h.code = code
			if code == selfupdate.ExitRestart {
				// A self-update (or its rollback) put another binary in
				// place. Exit without reporting the service stopped: the
				// service manager sees the process end unexpectedly and
				// runs the recovery actions installService sets (restart
				// after 5 s), which start the binary now at the service's
				// path. A reported stop with an exit code restarts only
				// with the non-crash-failures flag, which would restart a
				// config error (78) too.
				os.Exit(selfupdate.ExitRestart)
			}
			// A non-zero code is service-specific: the service manager
			// records it and applies the recovery actions.
			return code != 0, uint32(code)
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case h.code = <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// runService implements `uptight-agent service install|uninstall|start|stop`.
func runService(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: uptight-agent service install|uninstall|start|stop [-c agent.yaml] [-log-file path]")
		return 2
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("c", agent.DefaultConfigPath, "path to agent.yaml")
	logFile := fs.String("log-file", agent.DefaultLogFile, "the service's log file")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	var err error
	switch args[0] {
	case "install":
		err = installService(*cfg, *logFile)
	case "uninstall":
		err = withService(func(s *mgr.Service) error { return s.Delete() })
	case "start":
		err = withService(func(s *mgr.Service) error { return s.Start() })
	case "stop":
		err = withService(func(s *mgr.Service) error { _, err := s.Control(svc.Stop); return err })
	default:
		fmt.Fprintln(stderr, "usage: uptight-agent service install|uninstall|start|stop")
		return 2
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		fmt.Fprintln(stderr, "access denied: run this from an elevated (Administrator) prompt")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "service %s: %s done\n", serviceName, args[0])
	return 0
}

// installService registers the agent as an automatic service running as
// LocalSystem, restarted 5 s, 30 s and 60 s after a failure (the failure
// count resets after a day without one). A self-update relies on the first
// of these: the agent exits as a failure to run its new binary. It creates
// the config's and the log's directories so the first start can write them.
func installService(cfg, logFile string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	for _, dir := range []string{filepath.Dir(cfg), filepath.Dir(logFile), agent.DefaultStateDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists; uninstall it first", serviceName)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: serviceDisplay, Description: serviceDesc, StartType: mgr.StartAutomatic,
		DelayedAutoStart: true,
	}, "run", "-c", cfg, "-log-file", logFile)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, uint32((24 * time.Hour).Seconds()))
}

// withService opens the agent's service and runs fn on it.
func withService(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed: %w", serviceName, err)
	}
	defer s.Close()
	return fn(s)
}
