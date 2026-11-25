package discover

// Java vendor detection: which JDK or JRE build a java process runs on
// (Eclipse Temurin, Azul Zulu, Oracle JDK, a distribution's OpenJDK and so
// on), from two sources, best first:
//
//  1. The JDK's release file (<java home>/release, JDK 9 and later; JDK 8
//     builds have one too, usually without IMPLEMENTOR). Its IMPLEMENTOR
//     names the vendor and JAVA_VERSION the version. It is read with a size
//     cap, only when it is a regular file and no directory on the way is a
//     symlink (see readRelease).
//  2. The install path of the java executable, which most vendors make
//     recognisable: /usr/lib/jvm/temurin-17-jdk-amd64, C:\Program
//     Files\Zulu\zulu-17, /Library/Java/JavaVirtualMachines/corretto-17.jdk
//     and so on (see vendorFromPath).
//
// The result only labels inventory; nothing is decided from it.

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// The vendor labels the agent reports. They are plain names for people to
// read and filter by; central and the web UI treat them as opaque text.
const (
	vendorTemurin    = "Eclipse Temurin"
	vendorAdopt      = "AdoptOpenJDK"
	vendorZulu       = "Azul Zulu"
	vendorPrime      = "Azul Platform Prime"
	vendorCorretto   = "Amazon Corretto"
	vendorGraalVM    = "GraalVM"
	vendorSapMachine = "SapMachine"
	vendorMicrosoft  = "Microsoft Build of OpenJDK"
	vendorLiberica   = "BellSoft Liberica"
	vendorOracleJDK  = "Oracle JDK"
	vendorOracle     = "Oracle"
	vendorSemeru     = "IBM Semeru"
	vendorRedHat     = "Red Hat build of OpenJDK"
	vendorRHEL       = "OpenJDK (RHEL/Fedora)"
	vendorDebian     = "OpenJDK (Debian/Ubuntu)"
	vendorAlpine     = "OpenJDK (Alpine)"
	vendorHomebrew   = "OpenJDK (Homebrew)"
	vendorDragonwell = "Alibaba Dragonwell"
	vendorKona       = "Tencent Kona"
	vendorJetBrains  = "JetBrains Runtime"
	vendorOpenJDK    = "OpenJDK"
)

// maxReleaseBytes caps how much of a release file is read. Real ones are
// 1-3 KiB; anything after the cap is ignored.
const maxReleaseBytes = 32 << 10

// maxRuntimeField caps a vendor or version the agent reports, in bytes.
const maxRuntimeField = agentproto.MaxRuntimeField

// JavaRuntime is what the agent tells about the Java runtime of a process.
// Source is agentproto.VendorSourceRelease when the release file named the
// implementor, agentproto.VendorSourcePath when only the install path
// told, and "" when neither did (Vendor is then ""). Version is "" when
// unknown, whatever the Source.
type JavaRuntime struct {
	Vendor, Version, Source string
}

// javaRuntimeOf detects the runtime of java process p from its executable:
// the release file next to its bin/ directory, read under p.Root, then the
// path. An empty Exe (the OS would not say) gives the zero JavaRuntime.
func javaRuntimeOf(p Process) JavaRuntime {
	if p.Exe == "" {
		return JavaRuntime{}
	}
	pathVendor, pathVersion := vendorFromPath(p.Exe)
	rt := JavaRuntime{Vendor: pathVendor, Version: pathVersion}
	if pathVendor != "" {
		rt.Source = agentproto.VendorSourcePath
	}
	for _, home := range javaHomes(p.Exe) {
		rel, ok := readRelease(p.Root, home)
		if !ok {
			continue
		}
		if v := rel["JAVA_VERSION"]; v != "" {
			rt.Version = v
		}
		if v := releaseVendor(rel, pathVendor); v != "" {
			rt.Vendor, rt.Source = v, agentproto.VendorSourceRelease
		}
		break
	}
	rt.Vendor, rt.Version = cutField(rt.Vendor), cutField(rt.Version)
	return rt
}

// javaHomes are the directories that may hold the release file of the java
// executable exe: the directory above its bin/, and, when that is a JDK
// 8 jre/ directory, the JDK above it. None when exe is not in a bin/.
func javaHomes(exe string) []string {
	bin := filepath.Dir(exe)
	if !strings.EqualFold(filepath.Base(bin), "bin") {
		return nil
	}
	home := filepath.Dir(bin)
	if home == bin || home == "." {
		return nil
	}
	out := []string{home}
	if strings.EqualFold(filepath.Base(home), "jre") {
		if up := filepath.Dir(home); up != home {
			out = append(out, up)
		}
	}
	return out
}

// readRelease reads and parses <root><home>/release. root is the directory
// the process's paths resolve under (/proc/<pid>/root on Linux, so a
// containerised JDK is read from its own filesystem; "" for the agent's own
// root). The agent runs as root and the JDK may belong to anyone, so it
// refuses a path with a symlink in any directory below root (checked with
// Lstat, then the file is opened with O_NOFOLLOW), anything but a regular
// file, and reads at most maxReleaseBytes. A swap between the check and the
// open could at worst make it read another file's KEY="value" lines, of
// which it keeps only a few short, printable values.
func readRelease(root, home string) (map[string]string, bool) {
	if !filepath.IsAbs(home) {
		return nil, false
	}
	vol := filepath.VolumeName(home)
	dir := root + vol + string(filepath.Separator)
	if root == "" {
		dir = vol + string(filepath.Separator)
	}
	for _, part := range strings.Split(strings.Trim(home[len(vol):], `/\`), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		dir = filepath.Join(dir, part)
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() { // a symlink is not a directory to Lstat
			return nil, false
		}
	}
	data, err := readSmallRegular(filepath.Join(dir, "release"), maxReleaseBytes)
	if err != nil {
		return nil, false
	}
	return parseRelease(data), true
}

// releaseKeys are the release file keys the agent keeps.
var releaseKeys = map[string]bool{
	"IMPLEMENTOR": true, "IMPLEMENTOR_VERSION": true, "JAVA_VERSION": true,
	"BUILD_TYPE": true, "GRAALVM_VERSION": true,
}

// parseRelease reads KEY="value" (or KEY=value) lines, keeping releaseKeys
// whose value is printable ASCII. Values are cut to maxRuntimeField.
func parseRelease(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(bytes.NewReader(data), maxReleaseBytes))
	sc.Buffer(make([]byte, 0, 4096), maxReleaseBytes)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		k = strings.TrimSpace(k)
		if !ok || !releaseKeys[k] {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if v == "" || !printableASCII(v) {
			continue
		}
		out[k] = cutField(v)
	}
	return out
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// cutField cuts s to maxRuntimeField bytes (it is ASCII or a constant).
func cutField(s string) string {
	if len(s) > maxRuntimeField {
		return s[:maxRuntimeField]
	}
	return s
}

// releaseVendor maps a release file to a vendor label, "" when its
// IMPLEMENTOR is missing or unknown. pathVendor, the install path's label,
// adds the detail a release file cannot give: Oracle's own JDK and its
// OpenJDK builds both say "Oracle Corporation", and Ubuntu's builds say
// "Private Build".
func releaseVendor(rel map[string]string, pathVendor string) string {
	impl := strings.ToLower(rel["IMPLEMENTOR"])
	implVersion := strings.ToLower(rel["IMPLEMENTOR_VERSION"])
	switch {
	case impl == "":
		return ""
	case rel["GRAALVM_VERSION"] != "" || strings.Contains(impl, "graalvm"):
		return vendorGraalVM
	case strings.Contains(impl, "adoptium"):
		return vendorTemurin
	case strings.Contains(impl, "adoptopenjdk"):
		return vendorAdopt
	case strings.Contains(impl, "azul"):
		if strings.Contains(implVersion, "zing") || strings.Contains(implVersion, "prime") {
			return vendorPrime
		}
		return vendorZulu
	case strings.Contains(impl, "amazon"):
		return vendorCorretto
	case strings.HasPrefix(impl, "sap"):
		return vendorSapMachine
	case strings.Contains(impl, "microsoft"):
		return vendorMicrosoft
	case strings.Contains(impl, "bellsoft"):
		return vendorLiberica
	case strings.Contains(impl, "ibm") || strings.Contains(impl, "openj9"):
		return vendorSemeru
	case strings.Contains(impl, "red hat"):
		return vendorRedHat
	case strings.Contains(impl, "alibaba"):
		return vendorDragonwell
	case strings.Contains(impl, "tencent"):
		return vendorKona
	case strings.Contains(impl, "jetbrains"):
		return vendorJetBrains
	case impl == "debian" || impl == "ubuntu":
		return vendorDebian
	case impl == "alpine":
		return vendorAlpine
	case impl == "homebrew":
		return vendorHomebrew
	case strings.Contains(impl, "oracle"):
		switch {
		case pathVendor == vendorGraalVM:
			return vendorGraalVM
		case strings.EqualFold(rel["BUILD_TYPE"], "commercial") || pathVendor == vendorOracleJDK:
			return vendorOracleJDK
		}
		return vendorOracle
	case impl == "private build" || impl == "n/a" || strings.Contains(impl, "openjdk"):
		// a distribution or self-built OpenJDK: the path may say whose
		switch pathVendor {
		case vendorDebian, vendorRHEL, vendorAlpine, vendorHomebrew:
			return pathVendor
		}
		return vendorOpenJDK
	}
	return ""
}

// archTokens are CPU architecture names stripped from a directory name
// before its version is read, so x86_64 never reads as version 64.
var archTokens = regexp.MustCompile(`(?:x86[_-]64|amd64|aarch64|arm64|armhf|armel|ppc64le|ppc64el|ppc64|s390x|riscv64|i[36]86|x64|x86)`)

// pathVersionPrefixed is a version after jdk, jre, java or openjdk
// (jdk-17.0.9+9, jdk1.8.0_392, java-17-openjdk, openjdk@21);
// pathVersionBare a version standing alone between separators (temurin-17,
// 17.0.9).
var (
	pathVersionPrefixed = regexp.MustCompile(`(?:jdk|jre|java|openjdk)[-_@]?(\d+(?:\.\d+)*(?:[+_]\d+)?)`)
	pathVersionBare     = regexp.MustCompile(`(?:^|[-_@])(\d+(?:\.\d+)*(?:[+_]\d+)?)(?:$|[-_.+])`)
)

// debianJVM is a Debian or Ubuntu JVM directory under /usr/lib/jvm.
var debianJVM = regexp.MustCompile(`^java-\d+-openjdk-(?:amd64|arm64|armhf|armel|i386|ppc64el|s390x|riscv64|mips64el|loong64)$`)

// oracleBundle is an Oracle macOS bundle name (jdk-17.jdk, jdk1.8.0_391.jdk).
var oracleBundle = regexp.MustCompile(`^(?:jdk|jre)[-0-9._+]*\.jdk$`)

// rhelRelease is an RPM release tag (el9, fc39) in a JVM directory name.
var rhelRelease = regexp.MustCompile(`^(?:el|fc)\d+$`)

// pathParts splits a java executable path, Unix or Windows, into its
// lower-case directory names up to the java home: bin/java[.exe], a JDK 8
// jre/ and a macOS Contents/Home are dropped, and so is a drive letter.
func pathParts(exe string) []string {
	p := strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))
	if len(p) >= 2 && p[1] == ':' {
		p = p[2:]
	}
	var parts []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	parts = parts[:len(parts)-1] // the executable
	if n := len(parts); n > 0 && parts[n-1] == "bin" {
		parts = parts[:n-1]
	}
	if n := len(parts); n > 1 && parts[n-1] == "jre" {
		parts = parts[:n-1]
	}
	if n := len(parts); n > 2 && parts[n-2] == "contents" && parts[n-1] == "home" {
		parts = parts[:n-2]
	}
	return parts
}

// vendorFromPath guesses the vendor and version from the java executable's
// install path (see the README, Java vendor). The directory after /home/
// or C:\Users\ is a user name and never counts. It returns "" for what it
// cannot tell.
func vendorFromPath(exe string) (vendor, version string) {
	parts := pathParts(exe)
	if len(parts) == 0 {
		return "", ""
	}
	var tokens []string
	for i, part := range parts {
		if i == 1 && (parts[0] == "home" || parts[0] == "users") {
			continue // a user name
		}
		tokens = append(tokens, strings.FieldsFunc(part, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		})...)
	}
	// has reports a token equal to one of words, or one of them followed
	// by digits only (zulu17, jdk21).
	has := func(words ...string) bool {
		for _, t := range tokens {
			for _, w := range words {
				if rest, ok := strings.CutPrefix(t, w); ok && strings.Trim(rest, "0123456789") == "" {
					return true
				}
			}
		}
		return false
	}
	seq := func(names ...string) int { // index of names as consecutive parts, -1 if absent
		for i := 0; i+len(names) <= len(parts); i++ {
			ok := true
			for j, n := range names {
				if parts[i+j] != n {
					ok = false
					break
				}
			}
			if ok {
				return i
			}
		}
		return -1
	}
	anyRHEL := false
	for _, t := range tokens {
		if rhelRelease.MatchString(t) {
			anyRHEL = true
		}
	}
	last := parts[len(parts)-1]
	switch {
	case has("graalvm"):
		vendor = vendorGraalVM
	case has("temurin", "adoptium"):
		vendor = vendorTemurin
	case has("adoptopenjdk"):
		vendor = vendorAdopt
	case has("zing") || seq("azul", "prime") >= 0:
		vendor = vendorPrime
	case has("zulu", "azul"):
		vendor = vendorZulu
	case has("corretto"):
		vendor = vendorCorretto
	case has("sapmachine"):
		vendor = vendorSapMachine
	case has("msopenjdk", "microsoft"):
		vendor = vendorMicrosoft
	case has("liberica", "bellsoft"):
		vendor = vendorLiberica
	case has("semeru", "openj9", "ibm"):
		vendor = vendorSemeru
	case has("dragonwell"):
		vendor = vendorDragonwell
	case has("kona"):
		vendor = vendorKona
	case has("jbr", "jetbrains"):
		vendor = vendorJetBrains
	case has("redhat"):
		vendor = vendorRedHat
	case has("oracle", "javaappletplugin"),
		seq("usr", "java") == 0, // Oracle's RPM: /usr/java/jdk-17
		seq("program files", "java") >= 0 || seq("program files (x86)", "java") >= 0,
		seq("javavirtualmachines") >= 0 && oracleBundle.MatchString(last):
		vendor = vendorOracleJDK
	case has("cellar", "homebrew") && has("openjdk"):
		vendor = vendorHomebrew
	case anyRHEL && has("openjdk"):
		vendor = vendorRHEL
	case seq("usr", "lib", "jvm") == 0 && len(parts) == 4 && debianJVM.MatchString(last):
		vendor = vendorDebian
	case has("openjdk"):
		vendor = vendorOpenJDK
	}
	return vendor, cutField(pathVersion(parts))
}

// pathVersion reads a version from the java home's own directory name,
// then from the version directory of a Homebrew Cellar path and the store
// entry of a Nix path. "" when none has one.
func pathVersion(parts []string) string {
	cands := []string{parts[len(parts)-1]}
	for i, p := range parts {
		if p == "cellar" && i+2 < len(parts) {
			cands = append(cands, parts[i+2])
		}
		if i == 1 && parts[0] == "nix" && p == "store" && len(parts) > 2 {
			if _, name, ok := strings.Cut(parts[2], "-"); ok {
				cands = append(cands, name)
			}
		}
	}
	for _, c := range cands {
		c = archTokens.ReplaceAllString(c, "")
		// the longest prefixed version wins: java-17-openjdk-17.0.9.0.9 is
		// 17.0.9.0.9
		best := ""
		for _, m := range pathVersionPrefixed.FindAllStringSubmatch(c, -1) {
			if len(m[1]) > len(best) {
				best = m[1]
			}
		}
		if best != "" {
			return best
		}
		if m := pathVersionBare.FindStringSubmatch(c); m != nil {
			return m[1]
		}
	}
	return ""
}
