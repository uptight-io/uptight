package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"time"

	"uptight.io/uptight/internal/agent/selfupdate"
)

// NewSelfUpdater is the self-updater of this agent: its running binary,
// cfg's state directory, cfg's upgrade_url (else the URL built in), the
// release key built in, and cfg's ca_file for the downloads. A ca_file that
// does not load is left out here (agent.New refuses it anyway).
// configPath is the agent.yaml cfg was loaded from, which a download's
// trial run (selftest) checks; "" where nothing is applied (an Apply then
// fails before the swap). The trial run also runs in the agent's current
// working directory, where agent.yaml's relative paths (state_dir, ca_file,
// secrets_file) resolve for this agent.
func NewSelfUpdater(cfg *Config, version, configPath string) *selfupdate.Updater {
	if configPath != "" {
		if abs, err := filepath.Abs(configPath); err == nil {
			configPath = abs
		}
	}
	wd, _ := os.Getwd() // "": the trial run uses the new binary's directory
	base := cfg.UpgradeURL
	if base == "" {
		base = selfupdate.DefaultBaseURL
	}
	pool, _ := caPool(cfg)
	// Whether a service manager started the agent does not change while
	// it runs: asked once, not on every push.
	supervised := selfupdate.Supervised()
	return &selfupdate.Updater{
		Version:    version,
		StateDir:   cfg.StateDir,
		BaseURL:    base,
		AllowHTTP:  cfg.AllowInsecureHTTP,
		Key:        selfupdate.ReleaseKey,
		Executable: os.Executable,
		Now:        time.Now,
		Client:     selfupdate.NewHTTPClient(pool),
		Container:  runtime.GOOS == "linux" && inImageContainer("/"),
		Supervised: func() bool { return supervised },
		ConfigPath: configPath,
		WorkDir:    wd,
	}
}

// inImageContainer reports whether the agent runs in a container started
// from an image (Docker, Podman, Kubernetes), where a replaced binary is
// lost with the container: the markers Docker and Podman create, or the
// service variable Kubernetes sets. System containers (LXC, nspawn) keep
// their files and update like any host.
func inImageContainer(root string) bool {
	for _, p := range []string{".dockerenv", "run/.containerenv"} {
		if _, err := os.Stat(root + p); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}
