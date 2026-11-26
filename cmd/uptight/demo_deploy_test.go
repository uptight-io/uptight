package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// deploy/fly-demo/deploy.sh builds the Community edition, so it must never
// replace the public demo (the Fly app uptight-demo, the Pro build) by
// default. These tests run it with a stub flyctl that records its calls.

const demoDeployScript = "../../deploy/fly-demo/deploy.sh"

// runDemoDeploy runs the deploy script with args and the extra environment
// env against a stub fly whose `apps list` prints apps and whose
// `secrets list` prints secrets. It returns the fly calls, the script's
// stderr and its error.
func runDemoDeploy(t *testing.T, apps, secrets string, env []string, args ...string) ([]string, string, error) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "fly.log")
	stub := `#!/bin/sh
printf '%s\n' "$*" >> "$FLY_LOG"
case "$1 $2" in
  "apps list") printf '%s\n' "$FLY_APPS" ;;
  "secrets list") printf '%s\n' "$FLY_SECRETS" ;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "fly"), []byte(stub), 0o755))
	cmd := exec.Command("sh", append([]string{demoDeployScript}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FLY_LOG="+log, "FLY_APPS="+apps, "FLY_SECRETS="+secrets, "FORCE_PUBLIC_DEMO=", "UPTIGHT_DEMO_URL=")
	cmd.Env = append(cmd.Env, env...)
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &bytes.Buffer{}, &errb
	err := cmd.Run()
	var calls []string
	if b, rerr := os.ReadFile(log); rerr == nil {
		calls = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	}
	return calls, errb.String(), err
}

func deployCall(calls []string) string {
	for _, c := range calls {
		if strings.HasPrefix(c, "deploy ") {
			return c
		}
	}
	return ""
}

func TestDemoDeployNeedsAppName(t *testing.T) {
	calls, stderr, err := runDemoDeploy(t, `[]`, `[]`, nil)
	require.Error(t, err)
	require.Contains(t, stderr, "usage: deploy/fly-demo/deploy.sh APP-NAME")
	require.Empty(t, calls, "no fly call without an app name")
}

func TestDemoDeployRefusesPublicDemo(t *testing.T) {
	calls, stderr, err := runDemoDeploy(t, `[{"Name":"uptight-demo"}]`, `[]`, nil, "uptight-demo")
	require.Error(t, err)
	require.Contains(t, stderr, "refusing to deploy the Community build to uptight-demo")
	require.Empty(t, calls)

	// FORCE_PUBLIC_DEMO=1 is the deliberate override.
	calls, _, err = runDemoDeploy(t, `[{"Name":"uptight-demo"}]`, `[{"Name":"UPTIGHT_LICENSE"}]`,
		[]string{"FORCE_PUBLIC_DEMO=1"}, "uptight-demo")
	require.NoError(t, err)
	require.Contains(t, deployCall(calls), "--app uptight-demo ")
}

func TestDemoDeployRefusesLicensedApp(t *testing.T) {
	calls, stderr, err := runDemoDeploy(t, `[{"Name":"pro-staging"}]`, `[{"Name":"UPTIGHT_LICENSE","Digest":"x"}]`, nil, "pro-staging")
	require.Error(t, err)
	require.Contains(t, stderr, "it has a licence key")
	require.Empty(t, deployCall(calls))
}

func TestDemoDeployOtherApp(t *testing.T) {
	// A new app is created, then deployed as the Community build (no
	// GO_TAGS) with its own URL.
	calls, _, err := runDemoDeploy(t, `[]`, `[]`, nil, "my-demo")
	require.NoError(t, err)
	require.Contains(t, calls, "apps create my-demo")
	d := deployCall(calls)
	require.Contains(t, d, "--app my-demo ")
	require.Contains(t, d, "--dockerfile deploy/fly-demo/Dockerfile ")
	require.Contains(t, d, "UPTIGHT_DEMO_URL=https://my-demo.fly.dev ")
	require.NotContains(t, d, "GO_TAGS")

	// An existing app without a licence key is redeployed.
	calls, _, err = runDemoDeploy(t, `[{"Name":"my-demo"}]`, `[]`, nil, "my-demo")
	require.NoError(t, err)
	require.NotContains(t, calls, "apps create my-demo")
	require.Contains(t, deployCall(calls), "--app my-demo ")
}
