//go:build ignore

// reltool is the release scripts' helper for what the shell does badly or
// differently on Linux and macOS. It uses only the standard library and is
// run with the pinned Go toolchain from the repository root:
//
//	go run scripts/release/reltool.go <command> ...
//
// Commands:
//
//	tar -C <dir> -o <out.tar.gz|out.tar> -mtime <epoch> [-prefix <name/>]
//	    A reproducible archive of dir: entries sorted by path, owner
//	    root:root (0:0), every mtime the given epoch, mode 0755 for
//	    directories and executables and 0644 for other files, gzip with
//	    no name or time. The same tree gives the same bytes on every host.
//	manifest <deb>...
//	    The parts of a .deb that matter for comparing two builds: control
//	    fields, then every control.tar and data.tar entry with its type,
//	    mode, owner, size and SHA-256 (mtimes are left out).
//	scan <path>...
//	    Fails when a file, or a member of a .tar, .tar.gz, .tgz or .deb
//	    (recursively), looks like a secret: a release private key, a PGP
//	    or PEM private key, a license key, or a file named *.key.
//	checkbin [-version x.y.z] [-keys <list>] [-url <url>] [-go goX.Y.Z] <file>...
//	    Checks release binaries by their names (uptight-agent-<v>-<os>-<arch>[.exe],
//	    uptight-linux-<arch>, uptight-agent-linux-<arch>): built from the
//	    right main package for that platform, -trimpath, CGO_ENABLED=0,
//	    with the given Go version, version, release keys and upgrade URL.
//	notices [-tags <tags>] [-web <tree>] [-o <file>] <package>...
//	    THIRD_PARTY_NOTICES: the license files of every Go module the
//	    packages link (for linux, darwin, windows and freebsd), of the Go
//	    toolchain, and of every npm package in the web tree's node_modules.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "tar":
		err = cmdTar(args)
	case "manifest":
		err = cmdManifest(args)
	case "scan":
		err = cmdScan(args)
	case "checkbin":
		err = cmdCheckbin(args)
	case "notices":
		err = cmdNotices(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "reltool "+os.Args[1]+": "+err.Error())
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: reltool tar|manifest|scan|checkbin|notices ... (see the comment at the top of scripts/release/reltool.go)")
	os.Exit(2)
}

// ---- tar

func cmdTar(args []string) error {
	fl := flag.NewFlagSet("tar", flag.ExitOnError)
	dir := fl.String("C", "", "directory to archive")
	out := fl.String("o", "", "output file (.tar.gz, .tgz or .tar)")
	mtime := fl.Int64("mtime", -1, "mtime of every entry (SOURCE_DATE_EPOCH)")
	prefix := fl.String("prefix", "", "path prefix of every entry, such as name/")
	_ = fl.Parse(args)
	if *dir == "" || *out == "" || *mtime < 0 || fl.NArg() != 0 {
		return errors.New("usage: tar -C <dir> -o <out> -mtime <epoch> [-prefix <name/>]")
	}
	if *prefix != "" && !strings.HasSuffix(*prefix, "/") {
		*prefix += "/"
	}
	t := time.Unix(*mtime, 0).UTC()
	var paths []string
	err := filepath.WalkDir(*dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(*dir, p)
		if err != nil {
			return err
		}
		if rel != "." {
			paths = append(paths, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(paths)

	tmp := *out + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	var w io.Writer = f
	var gz *gzip.Writer
	if strings.HasSuffix(*out, ".gz") || strings.HasSuffix(*out, ".tgz") {
		gz, _ = gzip.NewWriterLevel(f, gzip.BestCompression)
		gz.ModTime = time.Time{} // no time, no name: reproducible
		w = gz
	}
	tw := tar.NewWriter(w)
	if *prefix != "" {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: *prefix, Mode: 0o755, ModTime: t,
			Uname: "root", Gname: "root", Format: tar.FormatPAX}); err != nil {
			return err
		}
	}
	for _, rel := range paths {
		p := filepath.Join(*dir, filepath.FromSlash(rel))
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		h := &tar.Header{Name: *prefix + rel, ModTime: t, Uname: "root", Gname: "root", Format: tar.FormatPAX}
		switch {
		case fi.IsDir():
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, h.Name+"/", 0o755
		case fi.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, target, 0o777
		case fi.Mode().IsRegular():
			h.Typeflag, h.Size, h.Mode = tar.TypeReg, fi.Size(), 0o644
			if fi.Mode().Perm()&0o111 != 0 {
				h.Mode = 0o755
			}
		default:
			return fmt.Errorf("%s: not a file, directory or symlink", p)
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			src, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, src)
			src.Close()
			if err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, *out)
}

// ---- deb parsing

// arMember is one member of an ar archive.
type arMember struct {
	name string
	data []byte
}

// readAr parses a (System V / GNU) ar archive, as dpkg writes .debs.
func readAr(b []byte) ([]arMember, error) {
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		return nil, errors.New("not an ar archive")
	}
	var ms []arMember
	off := 8
	for off < len(b) {
		if off+60 > len(b) {
			return nil, errors.New("truncated ar header")
		}
		h := b[off : off+60]
		if string(h[58:60]) != "`\n" {
			return nil, errors.New("bad ar header")
		}
		name := strings.TrimRight(strings.TrimSpace(string(h[0:16])), "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		if err != nil || size < 0 || off+60+size > len(b) {
			return nil, errors.New("bad ar member size")
		}
		ms = append(ms, arMember{name: name, data: b[off+60 : off+60+size]})
		off += 60 + size
		if size%2 == 1 {
			off++
		}
	}
	return ms, nil
}

// untar opens a (possibly gzipped) tar member by its name.
func untar(name string, data []byte) (*tar.Reader, error) {
	switch {
	case strings.HasSuffix(name, ".gz"), strings.HasSuffix(name, ".tgz"):
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return tar.NewReader(zr), nil
	case strings.HasSuffix(name, ".tar"):
		return tar.NewReader(bytes.NewReader(data)), nil
	}
	return nil, fmt.Errorf("%s: only gzip or uncompressed members are supported (build with -Zgzip)", name)
}

// ---- manifest

func cmdManifest(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: manifest <deb>...")
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, p := range args {
		if len(args) > 1 {
			fmt.Fprintf(w, "== %s\n", filepath.Base(p))
		}
		if err := manifest(w, p); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

func manifest(w io.Writer, p string) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	ms, err := readAr(b)
	if err != nil {
		return err
	}
	if len(ms) < 3 || ms[0].name != "debian-binary" || !strings.HasPrefix(ms[1].name, "control.tar") || !strings.HasPrefix(ms[2].name, "data.tar") {
		return errors.New("not a .deb (debian-binary, control.tar, data.tar)")
	}
	fmt.Fprintf(w, "format %s", ms[0].data)
	if len(ms) > 3 {
		return fmt.Errorf("unexpected member %s", ms[3].name)
	}
	type entry struct{ path, line string }
	var control []byte
	for _, m := range ms[1:3] {
		part := strings.SplitN(m.name, ".", 2)[0]
		tr, err := untar(m.name, m.data)
		if err != nil {
			return err
		}
		var es []entry
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("%s: %w", m.name, err)
			}
			name := "./" + strings.TrimPrefix(path.Clean("/"+h.Name), "/")
			if name == "./" {
				name = "."
			}
			sum, size := "-", "-"
			kind := "?"
			switch h.Typeflag {
			case tar.TypeReg, tar.TypeRegA:
				kind = "file"
				data, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				s := sha256.Sum256(data)
				sum, size = hex.EncodeToString(s[:]), strconv.Itoa(len(data))
				if part == "control" && name == "./control" {
					control = data
				}
			case tar.TypeDir:
				kind = "dir"
			case tar.TypeSymlink:
				kind, sum = "symlink", "-> "+h.Linkname
			case tar.TypeLink:
				kind, sum = "hardlink", "=> "+h.Linkname
			default:
				kind = fmt.Sprintf("type%c", h.Typeflag)
			}
			es = append(es, entry{name, fmt.Sprintf("%s %s %s %04o %d/%d %s/%s %s %s", part, name, kind,
				h.Mode&0o7777, h.Uid, h.Gid, h.Uname, h.Gname, size, sum)})
		}
		sort.Slice(es, func(i, j int) bool { return es[i].path < es[j].path })
		for i, e := range es {
			if i > 0 && es[i-1].path == e.path {
				return fmt.Errorf("%s: %s appears twice", m.name, e.path)
			}
			fmt.Fprintln(w, e.line)
		}
	}
	if control == nil {
		return errors.New("no control file")
	}
	for _, line := range strings.Split(strings.TrimRight(string(control), "\n"), "\n") {
		fmt.Fprintln(w, "field "+line)
	}
	return nil
}

// ---- scan

var secretPatterns = []struct {
	what string
	re   *regexp.Regexp
}{
	{"an uptight-release private key", regexp.MustCompile(`uptight-release-private-key-v1`)},
	{"a PGP private key", regexp.MustCompile(`BEGIN PGP PRIVATE`)},
	{"a PEM private key", regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)},
	{"a license key", regexp.MustCompile(`uptight-1\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}`)},
}

func cmdScan(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: scan <path>...")
	}
	var found []string
	report := func(where, what string) { found = append(found, where+": "+what) }
	for _, root := range args {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return scanBlob(p, b, report)
		})
		if err != nil {
			return err
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("%d file(s) look like secrets; nothing may be published:\n  %s", len(found), strings.Join(found, "\n  "))
	}
	return nil
}

// scanBlob checks one file's name and content, and the members of the
// archives it is.
func scanBlob(where string, b []byte, report func(where, what string)) error {
	if strings.HasSuffix(strings.ToLower(where), ".key") {
		report(where, "a file named *.key")
	}
	for _, p := range secretPatterns {
		if p.re.Match(b) {
			report(where, p.what)
		}
	}
	name := strings.ToLower(where)
	switch {
	case strings.HasSuffix(name, ".deb"):
		ms, err := readAr(b)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		for _, m := range ms {
			if m.name == "debian-binary" {
				continue
			}
			if err := scanTar(where+"!"+m.name, m.name, m.data, report); err != nil {
				return err
			}
		}
	case strings.HasSuffix(name, ".tar"), strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		return scanTar(where, name, b, report)
	}
	return nil
}

func scanTar(where, name string, b []byte, report func(where, what string)) error {
	tr, err := untar(name, b)
	if err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if err := scanBlob(where+"!"+h.Name, data, report); err != nil {
			return err
		}
	}
}

// ---- checkbin

var (
	agentNameRe   = regexp.MustCompile(`^uptight-agent-(\d+\.\d+\.\d+)-([a-z0-9]+)-([a-z0-9]+)(\.exe)?$`)
	stagedNameRe  = regexp.MustCompile(`^(uptight|uptight-agent)-(linux)-([a-z0-9]+)$`)
	errNotRelease = errors.New("not a release binary name")
)

func cmdCheckbin(args []string) error {
	fl := flag.NewFlagSet("checkbin", flag.ExitOnError)
	version := fl.String("version", "", "the release version, x.y.z")
	keys := fl.String("keys", "", "the release key list agents must contain")
	url := fl.String("url", "", "the upgrade URL agents must contain")
	goVersion := fl.String("go", "", "the Go version, such as go1.27.1")
	_ = fl.Parse(args)
	if fl.NArg() == 0 {
		return errors.New("usage: checkbin [-version x.y.z] [-keys <list>] [-url <url>] [-go goX.Y.Z] <file>...")
	}
	var problems []string
	for _, p := range fl.Args() {
		if err := checkbin(p, *version, *keys, *url, *goVersion); err != nil {
			problems = append(problems, filepath.Base(p)+": "+err.Error())
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n  "))
	}
	return nil
}

func checkbin(p, version, keys, url, goVersion string) error {
	name := filepath.Base(p)
	var cmd, goos, goarch string
	if m := agentNameRe.FindStringSubmatch(name); m != nil {
		cmd, goos, goarch = "uptight-agent", m[2], m[3]
		if version != "" && m[1] != version {
			return fmt.Errorf("named for version %s, not %s", m[1], version)
		}
		if (goos == "windows") != (m[4] == ".exe") {
			return errors.New("only windows binaries end in .exe")
		}
	} else if m := stagedNameRe.FindStringSubmatch(name); m != nil {
		cmd, goos, goarch = m[1], m[2], m[3]
	} else {
		return errNotRelease
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("not a Go binary: %w", err)
	}
	if want := "uptight.io/uptight/cmd/" + cmd; bi.Path != want {
		return fmt.Errorf("built from %s, not %s", bi.Path, want)
	}
	if goVersion != "" && bi.GoVersion != goVersion {
		return fmt.Errorf("built with %s, not %s", bi.GoVersion, goVersion)
	}
	set := map[string]string{}
	for _, s := range bi.Settings {
		set[s.Key] = s.Value
	}
	want := map[string]string{"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0", "-trimpath": "true"}
	if goarch == "arm" {
		want["GOARM"] = "7"
	}
	for k, v := range want {
		if set[k] != v {
			return fmt.Errorf("build setting %s is %q, want %q", k, set[k], v)
		}
	}
	if _, ok := set["-ldflags"]; ok {
		return errors.New("records -ldflags: not a -trimpath release build")
	}
	if version != "" && !bytes.Contains(data, []byte(version)) {
		return fmt.Errorf("the version %s is not in it (-X main.Version)", version)
	}
	if cmd == "uptight-agent" {
		if keys != "" && !containsList(data, keys) {
			return errors.New("the release key list is not in it exactly (-X selfupdate.ReleaseKey)")
		}
		if url != "" && !bytes.Contains(data, []byte(url)) {
			return errors.New("the upgrade URL is not in it (-X selfupdate.DefaultBaseURL)")
		}
	}
	return nil
}

// containsList reports whether data holds list as a whole key list: an
// occurrence not directly after or before a comma, so one key of a longer
// list does not count (nor a longer list for a shorter one).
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

// ---- notices

func cmdNotices(args []string) error {
	fl := flag.NewFlagSet("notices", flag.ExitOnError)
	tags := fl.String("tags", "", "Go build tags")
	web := fl.String("web", "", "a built web tree with node_modules")
	out := fl.String("o", "", "output file (default stdout)")
	_ = fl.Parse(args)
	pkgs := fl.Args()

	var b bytes.Buffer
	b.WriteString("THIRD-PARTY SOFTWARE NOTICES\n\n" +
		"This software includes the third-party components listed below, each\n" +
		"under its own license, reproduced here.\n")
	if len(pkgs) > 0 {
		if err := goNotices(&b, pkgs, *tags); err != nil {
			return err
		}
	}
	if *web != "" {
		if err := npmNotices(&b, *web); err != nil {
			return err
		}
	}
	if *out == "" {
		_, err := os.Stdout.Write(b.Bytes())
		return err
	}
	return os.WriteFile(*out, b.Bytes(), 0o644)
}

var licenseFileRe = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents|unlicense)([.-].*)?$`)

// licenseFiles is the license files at the top of dir, sorted.
func licenseFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() && licenseFileRe.MatchString(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

func section(b *bytes.Buffer, title string, files []string, license string) error {
	b.WriteString("\n" + strings.Repeat("=", 78) + "\n" + title + "\n")
	if license != "" {
		b.WriteString("License: " + license + "\n")
	}
	b.WriteString(strings.Repeat("=", 78) + "\n")
	if len(files) == 0 {
		b.WriteString("\n(no license file in the package; see its declared license above)\n")
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		b.WriteString("\n--- " + filepath.Base(f) + "\n\n")
		b.Write(bytes.TrimRight(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), "\n"))
		b.WriteString("\n")
	}
	return nil
}

func goTool() string {
	if g := os.Getenv("GO"); g != "" {
		return g
	}
	return "go"
}

func goNotices(b *bytes.Buffer, pkgs []string, tags string) error {
	type mod struct{ path, version, dir string }
	mods := map[string]mod{}
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		args := []string{"list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{with .Replace}}\t{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}{{end}}"}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		args = append(args, pkgs...)
		cmd := exec.Command(goTool(), args...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("go list for %s: %w", goos, err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Split(line, "\t")
			switch len(f) {
			case 3:
				mods[f[0]] = mod{f[0], f[1], f[2]}
			case 6:
				mods[f[0]] = mod{f[0], f[1] + " => " + f[3] + " " + f[4], f[5]}
			}
		}
	}
	paths := make([]string, 0, len(mods))
	for p := range mods {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	gorootOut, err := exec.Command(goTool(), "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return fmt.Errorf("go env: %w", err)
	}
	gl := strings.Fields(string(gorootOut))
	if len(gl) != 2 {
		return errors.New("go env GOROOT GOVERSION: unexpected output")
	}
	b.WriteString("\nGo components: the Go standard library and runtime, and " + strconv.Itoa(len(paths)) + " modules.\n")
	gofiles, err := licenseFiles(gl[0])
	if err != nil {
		return err
	}
	if err := section(b, "The Go programming language ("+gl[1]+")", gofiles, "BSD-3-Clause"); err != nil {
		return err
	}
	for _, p := range paths {
		m := mods[p]
		if m.dir == "" {
			return fmt.Errorf("module %s is not downloaded (go mod download)", p)
		}
		files, err := licenseFiles(m.dir)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("module %s %s has no license file at %s", m.path, m.version, m.dir)
		}
		if err := section(b, "Go module "+m.path+" "+m.version, files, ""); err != nil {
			return err
		}
	}
	return nil
}

func npmNotices(b *bytes.Buffer, tree string) error {
	root := filepath.Join(tree, "node_modules")
	type pkg struct{ name, version, license, dir string }
	var pkgs []pkg
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "package.json" {
			return nil
		}
		// A package's own package.json sits right under node_modules/<name>
		// or node_modules/@scope/<name>.
		dir := filepath.Dir(p)
		parent := filepath.Base(filepath.Dir(dir))
		if parent != "node_modules" && !(strings.HasPrefix(parent, "@") && filepath.Base(filepath.Dir(filepath.Dir(dir))) == "node_modules") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var meta struct {
			Name    string          `json:"name"`
			Version string          `json:"version"`
			License json.RawMessage `json:"license"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		lic := strings.Trim(string(meta.License), `"`)
		if strings.HasPrefix(lic, "{") {
			var l struct{ Type string }
			_ = json.Unmarshal(meta.License, &l)
			lic = l.Type
		}
		if meta.Name == "" {
			return nil
		}
		pkgs = append(pkgs, pkg{meta.Name, meta.Version, lic, dir})
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].name != pkgs[j].name {
			return pkgs[i].name < pkgs[j].name
		}
		return pkgs[i].version < pkgs[j].version
	})
	b.WriteString("\nnpm components of the web UI: " + strconv.Itoa(len(pkgs)) + " packages.\n")
	seen := map[string]bool{}
	for _, p := range pkgs {
		key := p.name + "@" + p.version
		if seen[key] {
			continue
		}
		seen[key] = true
		files, err := licenseFiles(p.dir)
		if err != nil {
			return err
		}
		if err := section(b, "npm package "+key, files, p.license); err != nil {
			return err
		}
	}
	return nil
}
