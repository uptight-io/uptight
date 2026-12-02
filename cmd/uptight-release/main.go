// Command uptight-release makes and checks the signatures that let
// uptight-agent replace itself with a new release (signed self-update).
//
// A release key is an Ed25519 key pair. Its private half is kept offline,
// away from central and from the build that publishes agents; the public
// halves of up to three release keys (the current one and offline spares)
// are compiled into the agents as a comma-separated list (RELEASE_PUBKEY in
// the Makefile, dist/keys/release-ed25519.pub). An agent installs a release
// only when its .sig file verifies with one of those public keys and names
// the agent's own OS and architecture, a version newer than its own, and
// the binary's SHA-256.
//
//	uptight-release keygen -out release.key
//	uptight-release sign -key release.key [-pub <base64>[,<base64>...]] -version 0.10.0 bin/agents/uptight-agent-0.10.0-*
//	uptight-release verify -pub <base64>[,<base64>...] bin/agents/uptight-agent-0.10.0-linux-amd64
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"uptight.io/uptight/internal/agent/selfupdate"
	"uptight.io/uptight/internal/agentproto"
)

// keyMagic is the first line of a private key file.
const keyMagic = "uptight-release-private-key-v1"

// agentPath is the main package of the binaries that may be signed.
const agentPath = "uptight.io/uptight/cmd/uptight-agent"

const usage = `usage: uptight-release <command>

commands:
  keygen -out <file>                                   make a release key pair; prints the public key
  sign -key <file> [-pub <keys>] -version x.y.z <binary>...
                                                       write <binary>.sig next to each agent binary
  verify -pub <keys> <binary>...                       check each binary against its .sig

<keys> is the release key list the agents are built with: one to three
base64 public keys separated by commas.`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		var err error
		switch args[0] {
		case "keygen":
			err = keygen(args[1:], stdout, stderr)
		case "sign":
			err = sign(args[1:], stdout, stderr)
		case "verify":
			err = verify(args[1:], stdout, stderr)
		default:
			fmt.Fprintln(stderr, usage)
			return 2
		}
		if errors.Is(err, flag.ErrHelp) || errors.Is(err, errUsage) {
			return 2
		}
		if err != nil {
			fmt.Fprintln(stderr, "uptight-release "+args[0]+": "+err.Error())
			return 1
		}
		return 0
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

// errUsage is a usage error already printed.
var errUsage = errors.New("usage")

// keygen writes a new private key to -out (which must not exist), mode
// 0600, and prints the base64 public key.
func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "private key file to create (mode 0600; must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: uptight-release keygen -out <file>")
		return errUsage
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(keyMagic + "\n" + base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(*out)
		return err
	}
	fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(pub))
	return nil
}

// readKey reads a private key file strictly. On Unix the file must not be
// readable by group or others.
func readKey(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if runtime.GOOS != "windows" {
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s is readable by group or others; chmod 600 it", path)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(raw) > 1024 || len(lines) != 2 || lines[0] != keyMagic {
		return nil, fmt.Errorf("%s is not an uptight-release private key file", path)
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(lines[1])
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: the key is not 32 bytes of base64", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// releaseOf names the release file at path for version: its file name must
// be selfupdate.BinaryName(version, goos, goarch).
func releaseOf(path, version string) (selfupdate.Release, error) {
	name := filepath.Base(path)
	prefix := "uptight-agent-" + version + "-"
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return selfupdate.Release{}, fmt.Errorf("%s: the name must be uptight-agent-%s-<goos>-<goarch>[.exe]", name, version)
	}
	rest = strings.TrimSuffix(rest, ".exe")
	goos, goarch, ok := strings.Cut(rest, "-")
	if !ok || goos == "" || goarch == "" || strings.Contains(goarch, "-") || selfupdate.BinaryName(version, goos, goarch) != name {
		return selfupdate.Release{}, fmt.Errorf("%s: the name must be uptight-agent-%s-<goos>-<goarch>[.exe]", name, version)
	}
	return selfupdate.Release{Version: version, GOOS: goos, GOARCH: goarch}, nil
}

// checkBinary checks that data is an uptight-agent Go binary built for
// rel's OS and architecture, from its embedded build information, and
// that it was built as rel's version (-X main.Version; see checkVersion).
func checkBinary(name string, data []byte, rel selfupdate.Release) error {
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("%s: not a Go binary with build information: %w", name, err)
	}
	if bi.Path != agentPath {
		return fmt.Errorf("%s: built from %s, not %s", name, bi.Path, agentPath)
	}
	settings := map[string]string{}
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != rel.GOOS || settings["GOARCH"] != rel.GOARCH {
		return fmt.Errorf("%s: built for %s/%s, but its name says %s/%s", name, settings["GOOS"], settings["GOARCH"], rel.GOOS, rel.GOARCH)
	}
	return nil
}

// checkVersion checks that the binary at path (data) was built as rel's
// version. A binary stamped with another version would start as the old
// one after a self-update; the agents refuse it anyway (they run
// `selftest`, which prints the version, on a download before they swap it
// in), but it is better caught here.
//
// Three checks, the first that applies:
//   - the -ldflags build setting (absent from -trimpath builds, such as
//     make build-agents) names main.Version;
//   - the binary is for this host's OS and architecture: it is run with
//     `version` (relative paths made absolute first) and must print
//     "uptight-agent <version>";
//   - otherwise the version string must at least appear in the binary
//     (-X stores it verbatim), and note says what was not checked.
func checkVersion(ctx context.Context, path string, data []byte, rel selfupdate.Release) (note string, err error) {
	name := filepath.Base(path)
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("%s: not a Go binary with build information: %w", name, err)
	}
	for _, st := range bi.Settings {
		if st.Key != "-ldflags" {
			continue
		}
		switch v, ok := ldflagVersion(st.Value); {
		case !ok:
			return "", fmt.Errorf("%s: not built with -ldflags \"-X main.Version=%s\" (use make release-agents)", name, rel.Version)
		case v != rel.Version:
			return "", fmt.Errorf("%s: built as version %s (-X main.Version), not %s", name, v, rel.Version)
		}
		return "", nil
	}
	if rel.GOOS == runtime.GOOS && rel.GOARCH == runtime.GOARCH {
		if err := selfupdate.RunVersion(ctx, path, rel.Version); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		return "", nil
	}
	if !bytes.Contains(data, []byte(rel.Version)) {
		return "", fmt.Errorf("%s: the version %s is nowhere in it: it was not built with -X main.Version=%s", name, rel.Version, rel.Version)
	}
	return fmt.Sprintf("; version not run here (built for %s/%s), the agents check it before installing", rel.GOOS, rel.GOARCH), nil
}

// ldflagVersion is the value the -ldflags build setting gives main.Version
// (the last -X main.Version=…), and whether it sets one. It accepts
// "-X main.Version=v", "-X=main.Version=v" and either with "--", and
// quotes around a value as `go build` records them.
func ldflagVersion(ldflags string) (string, bool) {
	unquote := func(s string) string {
		if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
			return s[1 : len(s)-1]
		}
		return s
	}
	fields := strings.Fields(ldflags)
	version, found := "", false
	for i := 0; i < len(fields); i++ {
		f := strings.TrimPrefix(fields[i], "-")
		var arg string
		switch {
		case f == "-X" || f == "X":
			if i+1 >= len(fields) {
				continue
			}
			i++
			arg = fields[i]
		case strings.HasPrefix(f, "-X=") || strings.HasPrefix(f, "X="):
			_, arg, _ = strings.Cut(f, "=")
		default:
			continue
		}
		if v, ok := strings.CutPrefix(unquote(arg), "main.Version="); ok {
			version, found = unquote(v), true
		}
	}
	return version, found
}

// sign writes <binary>.sig for every binary.
func sign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "private key file (from keygen)")
	pubFlag := fs.String("pub", "", "the release key list the binaries were built with (RELEASE_PUBKEY: base64 keys, comma-separated); -key must be one of them and each binary must contain the list")
	version := fs.String("version", "", "the release version, x.y.z")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyFile == "" || *version == "" || fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: uptight-release sign -key <file> [-pub <keys>] -version x.y.z <binary>...")
		return errUsage
	}
	if _, ok := agentproto.ParseStrictVersion(*version); !ok {
		return fmt.Errorf("-version %q is not x.y.z", *version)
	}
	priv, err := readKey(*keyFile)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	// list is the exact ReleaseKey string the binaries must contain.
	var list string
	if *pubFlag != "" {
		keys, err := selfupdate.ParsePublicKeys(*pubFlag)
		if err != nil {
			return fmt.Errorf("-pub: %w", err)
		}
		if !slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(pub) }) {
			if len(keys) == 1 {
				return errors.New("-key does not match -pub: the agents would refuse these signatures")
			}
			return fmt.Errorf("-key is none of the %d keys in -pub: the agents would refuse these signatures", len(keys))
		}
		list = selfupdate.FormatPublicKeys(keys)
	}
	for _, path := range fs.Args() {
		if strings.HasSuffix(path, ".sig") {
			continue // a glob over bin/agents also matches earlier signatures
		}
		rel, err := releaseOf(path, *version)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) > selfupdate.MaxBinaryBytes {
			return fmt.Errorf("%s is larger than the %d bytes agents download", path, selfupdate.MaxBinaryBytes)
		}
		if err := checkBinary(filepath.Base(path), data, rel); err != nil {
			return err
		}
		note, err := checkVersion(context.Background(), path, data, rel)
		if err != nil {
			return err
		}
		if list != "" && !containsList(data, list) {
			return fmt.Errorf("%s was not built with this release key list (RELEASE_PUBKEY=%s): it could not update itself again", path, list)
		}
		sum := sha256.Sum256(data)
		rel.SHA256 = hex.EncodeToString(sum[:])
		sig := selfupdate.FormatSig(rel, ed25519.Sign(priv, rel.Message()))
		if err := writeFile(path+".sig", sig); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "signed %s (%s/%s, sha256 %s%s)\n", filepath.Base(path), rel.GOOS, rel.GOARCH, rel.SHA256, note)
	}
	return nil
}

// containsList reports whether data holds list as a whole ReleaseKey
// list: an occurrence not directly after or before a comma, so a binary
// built with "A,B" does not pass for the list "B" (nor "A,B" for "B,C").
func containsList(data []byte, list string) bool {
	l := []byte(list)
	for off := 0; ; {
		i := bytes.Index(data[off:], l)
		if i < 0 {
			return false
		}
		i += off
		end := i + len(l)
		if (i == 0 || data[i-1] != ',') && (end >= len(data) || data[end] != ',') {
			return true
		}
		off = i + 1
	}
}

// writeFile writes data to path (mode 0644) through a temp file and a
// rename.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// verify checks each binary against its .sig, as an agent would (without
// the "newer than me" rule).
func verify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubFlag := fs.String("pub", "", "the release key list: base64 public keys, comma-separated; a signature by any of them verifies")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubFlag == "" || fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: uptight-release verify -pub <keys> <binary>...")
		return errUsage
	}
	keys, err := selfupdate.ParsePublicKeys(*pubFlag)
	if err != nil {
		return fmt.Errorf("-pub: %w", err)
	}
	for _, path := range fs.Args() {
		if strings.HasSuffix(path, ".sig") {
			continue // a glob over the release directory also matches the signatures
		}
		raw, err := readCapped(path+".sig", selfupdate.MaxSigBytes)
		if err != nil {
			return err
		}
		sig, err := selfupdate.ParseSig(raw)
		if err != nil {
			return fmt.Errorf("%s.sig: %w", path, err)
		}
		rel, err := releaseOf(path, sig.Version)
		if err != nil {
			return fmt.Errorf("%s (signed as version %s): %w", path, sig.Version, err)
		}
		data, err := readCapped(path, selfupdate.MaxBinaryBytes)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		rel.SHA256 = hex.EncodeToString(sum[:])
		if err := sig.Check(keys, rel); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintf(stdout, "OK %s: %s %s/%s, sha256 %s\n", filepath.Base(path), rel.Version, rel.GOOS, rel.GOARCH, rel.SHA256)
	}
	return nil
}

// readCapped reads path, refusing more than limit bytes.
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}
