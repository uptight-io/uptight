package discover

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover/proctest"
	"github.com/brandonmc21/uptight/internal/agentproto"
)

func TestVendorFromPath(t *testing.T) {
	cases := []struct{ exe, vendor, version string }{
		// Linux packages and tarballs
		{"/usr/lib/jvm/java-17-openjdk-amd64/bin/java", vendorDebian, "17"},
		{"/usr/lib/jvm/java-8-openjdk-arm64/jre/bin/java", vendorDebian, "8"},
		{"/usr/lib/jvm/java-17-openjdk-17.0.9.0.9-2.el9.x86_64/bin/java", vendorRHEL, "17.0.9.0.9"},
		{"/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.392.b08-4.el8.x86_64/jre/bin/java", vendorRHEL, "1.8.0.392"},
		{"/usr/lib/jvm/java-17-openjdk/bin/java", vendorOpenJDK, "17"},
		{"/usr/lib/jvm/temurin-17-jdk-amd64/bin/java", vendorTemurin, "17"},
		{"/opt/zulu/zulu17.44.53-ca-jdk17.0.8.1-linux_x64/bin/java", vendorZulu, "17.0.8.1"},
		{"/opt/zing/zing-jdk17/bin/java", vendorPrime, "17"},
		{"/usr/lib/jvm/java-17-amazon-corretto/bin/java", vendorCorretto, "17"},
		{"/opt/amazon-corretto-17.0.9.8.1-linux-x64/bin/java", vendorCorretto, "17.0.9.8.1"},
		{"/opt/graalvm-jdk-21.0.1+12.1/bin/java", vendorGraalVM, "21.0.1+12"},
		{"/usr/lib/jvm/sapmachine-17/bin/java", vendorSapMachine, "17"},
		{"/usr/lib/jvm/msopenjdk-17-amd64/bin/java", vendorMicrosoft, "17"},
		{"/usr/lib/jvm/bellsoft-java17-amd64/bin/java", vendorLiberica, "17"},
		{"/opt/ibm/semeru-17/bin/java", vendorSemeru, "17"},
		{"/opt/openj9/jdk-11.0.21+9/bin/java", vendorSemeru, "11.0.21+9"},
		{"/usr/java/jdk-17.0.9/bin/java", vendorOracleJDK, "17.0.9"},
		{"/usr/java/jdk1.8.0_391/jre/bin/java", vendorOracleJDK, "1.8.0_391"},
		{"/usr/lib/jvm/jdk-17-oracle-x64/bin/java", vendorOracleJDK, "17"},
		{"/opt/idea/jbr/bin/java", vendorJetBrains, ""},
		{"/nix/store/0c4ss9b2yy0z2lq7w1in2ll5pb8wc5pm-openjdk-17.0.9+9/lib/openjdk/bin/java", vendorOpenJDK, "17.0.9+9"},
		// unknown: the container layout shared by several vendors, a bare path
		{"/opt/java/openjdk/bin/java", vendorOpenJDK, ""},
		{"/usr/bin/java", "", ""},
		{"/srv/runtime/bin/java", "", ""},
		// a user named oracle is not Oracle
		{"/home/oracle/apps/runtime/bin/java", "", ""},
		// macOS
		{"/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java", vendorTemurin, "17"},
		{"/Library/Java/JavaVirtualMachines/zulu-21.jdk/Contents/Home/bin/java", vendorZulu, "21"},
		{"/Library/Java/JavaVirtualMachines/amazon-corretto-17.jdk/Contents/Home/bin/java", vendorCorretto, "17"},
		{"/Library/Java/JavaVirtualMachines/microsoft-17.jdk/Contents/Home/bin/java", vendorMicrosoft, "17"},
		{"/Library/Java/JavaVirtualMachines/liberica-jdk-17.jdk/Contents/Home/bin/java", vendorLiberica, "17"},
		{"/Library/Java/JavaVirtualMachines/jdk-17.jdk/Contents/Home/bin/java", vendorOracleJDK, "17"},
		{"/Library/Java/JavaVirtualMachines/jdk1.8.0_391.jdk/Contents/Home/jre/bin/java", vendorOracleJDK, "1.8.0_391"},
		{"/Users/bob/Library/Java/JavaVirtualMachines/corretto-17.0.9/Contents/Home/bin/java", vendorCorretto, "17.0.9"},
		{"/opt/homebrew/Cellar/openjdk@17/17.0.9/libexec/openjdk.jdk/Contents/Home/bin/java", vendorHomebrew, "17.0.9"},
		// Windows
		{`C:\Program Files\Eclipse Adoptium\jdk-17.0.9.9-hotspot\bin\java.exe`, vendorTemurin, "17.0.9.9"},
		{`C:\Program Files\Zulu\zulu-17\bin\java.exe`, vendorZulu, "17"},
		{`C:\Program Files\Amazon Corretto\jdk17.0.9_8\bin\java.exe`, vendorCorretto, "17.0.9_8"},
		{`C:\Program Files\Microsoft\jdk-17.0.9.8-hotspot\bin\javaw.exe`, vendorMicrosoft, "17.0.9.8"},
		{`C:\Program Files\RedHat\java-17-openjdk-17.0.9.0.9-1\bin\java.exe`, vendorRedHat, "17.0.9.0.9"},
		{`C:\Program Files\BellSoft\LibericaJDK-17\bin\java.exe`, vendorLiberica, "17"},
		{`C:\Program Files\Semeru\jdk-17.0.9.9-openj9\bin\java.exe`, vendorSemeru, "17.0.9.9"},
		{`C:\Program Files\Java\jdk-17\bin\java.exe`, vendorOracleJDK, "17"},
		{`C:\Program Files (x86)\Java\jre1.8.0_391\bin\java.exe`, vendorOracleJDK, "1.8.0_391"},
		{`C:\Users\oracle\.jdks\corretto-17.0.9\bin\java.exe`, vendorCorretto, "17.0.9"},
		{"", "", ""},
	}
	for _, c := range cases {
		vendor, version := vendorFromPath(c.exe)
		require.Equal(t, c.vendor, vendor, c.exe)
		require.Equal(t, c.version, version, c.exe)
	}
}

func TestReleaseVendor(t *testing.T) {
	cases := []struct {
		rel        map[string]string
		pathVendor string
		want       string
	}{
		{map[string]string{"IMPLEMENTOR": "Eclipse Adoptium"}, vendorOpenJDK, vendorTemurin},
		{map[string]string{"IMPLEMENTOR": "AdoptOpenJDK"}, "", vendorAdopt},
		{map[string]string{"IMPLEMENTOR": "Azul Systems, Inc.", "IMPLEMENTOR_VERSION": "Zulu17.44+53-CA"}, "", vendorZulu},
		{map[string]string{"IMPLEMENTOR": "Azul Systems, Inc.", "IMPLEMENTOR_VERSION": "Zing24.01.0.0-b2-product-linux-X86_64"}, "", vendorPrime},
		{map[string]string{"IMPLEMENTOR": "Amazon.com Inc."}, "", vendorCorretto},
		{map[string]string{"IMPLEMENTOR": "SAP SE"}, "", vendorSapMachine},
		{map[string]string{"IMPLEMENTOR": "Microsoft"}, "", vendorMicrosoft},
		{map[string]string{"IMPLEMENTOR": "BellSoft"}, "", vendorLiberica},
		{map[string]string{"IMPLEMENTOR": "IBM Corporation"}, vendorOpenJDK, vendorSemeru},
		{map[string]string{"IMPLEMENTOR": "Red Hat, Inc."}, vendorRHEL, vendorRedHat},
		{map[string]string{"IMPLEMENTOR": "Debian"}, "", vendorDebian},
		{map[string]string{"IMPLEMENTOR": "Private Build"}, vendorDebian, vendorDebian},
		{map[string]string{"IMPLEMENTOR": "Private Build"}, vendorCorretto, vendorOpenJDK},
		{map[string]string{"IMPLEMENTOR": "Homebrew"}, "", vendorHomebrew},
		{map[string]string{"IMPLEMENTOR": "GraalVM Community"}, "", vendorGraalVM},
		{map[string]string{"IMPLEMENTOR": "Oracle Corporation", "GRAALVM_VERSION": "23.1.1"}, "", vendorGraalVM},
		{map[string]string{"IMPLEMENTOR": "Oracle Corporation", "BUILD_TYPE": "commercial"}, "", vendorOracleJDK},
		{map[string]string{"IMPLEMENTOR": "Oracle Corporation"}, vendorOracleJDK, vendorOracleJDK},
		{map[string]string{"IMPLEMENTOR": "Oracle Corporation"}, "", vendorOracle},
		{map[string]string{"IMPLEMENTOR": "Some Unknown Builder"}, vendorZulu, ""},
		{map[string]string{"JAVA_VERSION": "1.8.0_391"}, vendorOracleJDK, ""},
	}
	for _, c := range cases {
		require.Equal(t, c.want, releaseVendor(c.rel, c.pathVendor), "%v / %q", c.rel, c.pathVendor)
	}
}

func TestParseRelease(t *testing.T) {
	data := "JAVA_VERSION=\"17.0.9\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n" +
		"OS_NAME=\"Linux\"\nBUILD_TYPE=commercial\nIMPLEMENTOR_VERSION=\"bad\x01value\"\n" +
		"GRAALVM_VERSION=\"" + strings.Repeat("9", 100) + "\"\nnot a key line\n"
	got := parseRelease([]byte(data))
	require.Equal(t, map[string]string{
		"JAVA_VERSION": "17.0.9", "IMPLEMENTOR": "Eclipse Adoptium", "BUILD_TYPE": "commercial",
		"GRAALVM_VERSION": strings.Repeat("9", agentproto.MaxRuntimeField),
	}, got)
}

// realTempDir is a temporary directory with no symlink on its path (macOS
// puts them under /var, a symlink to /private/var), as readRelease wants.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

// writeJDK makes <dir>/bin/java and <dir>/release with the given content.
func writeJDK(t *testing.T, dir, release string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "bin"), 0o755))
	exe := filepath.Join(dir, "bin", "java")
	require.NoError(t, os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755))
	if release != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "release"), []byte(release), 0o644))
	}
	return exe
}

func TestJavaRuntimeOfReadsRelease(t *testing.T) {
	base := realTempDir(t)
	// the release file beats the path
	exe := writeJDK(t, filepath.Join(base, "opt", "java", "openjdk"),
		"IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.1\"\n")
	require.Equal(t, JavaRuntime{Vendor: vendorTemurin, Version: "21.0.1", Source: agentproto.VendorSourceRelease},
		javaRuntimeOf(Process{Exe: exe}))

	// a JDK 8 release file (in the JDK above jre/) without IMPLEMENTOR
	// gives the version only; the path gives the vendor
	jdk8 := filepath.Join(base, "opt", "zulu8-jdk")
	writeJDK(t, jdk8, "JAVA_VERSION=\"1.8.0_392\"\n")
	exe8 := writeJDK(t, filepath.Join(jdk8, "jre"), "")
	require.Equal(t, JavaRuntime{Vendor: vendorZulu, Version: "1.8.0_392", Source: agentproto.VendorSourcePath},
		javaRuntimeOf(Process{Exe: exe8}))

	// no release file: the path alone
	exeZ := writeJDK(t, filepath.Join(base, "opt", "zulu-17"), "")
	require.Equal(t, JavaRuntime{Vendor: vendorZulu, Version: "17", Source: agentproto.VendorSourcePath},
		javaRuntimeOf(Process{Exe: exeZ}))

	// nothing known
	exeU := writeJDK(t, filepath.Join(base, "srv", "rt"), "")
	require.Equal(t, JavaRuntime{}, javaRuntimeOf(Process{Exe: exeU}))
	require.Equal(t, JavaRuntime{}, javaRuntimeOf(Process{}))
}

// The release file is read under the process's root, as a containerised
// JDK sees its own filesystem.
func TestJavaRuntimeOfUnderRoot(t *testing.T) {
	root := t.TempDir()
	writeJDK(t, filepath.Join(root, "opt", "java", "openjdk"), "IMPLEMENTOR=\"IBM Corporation\"\nJAVA_VERSION=\"17.0.9\"\n")
	rt := javaRuntimeOf(Process{Exe: "/opt/java/openjdk/bin/java", Root: root})
	require.Equal(t, JavaRuntime{Vendor: vendorSemeru, Version: "17.0.9", Source: agentproto.VendorSourceRelease}, rt)
}

func TestReadReleaseRefusesSymlinksAndOddFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	base := realTempDir(t)
	secret := filepath.Join(base, "secret")
	require.NoError(t, os.MkdirAll(secret, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(secret, "release"), []byte("IMPLEMENTOR=\"Leaked\"\n"), 0o644))

	// the release file itself is a symlink
	jdk := filepath.Join(base, "jdk-a")
	exe := writeJDK(t, jdk, "")
	require.NoError(t, os.Symlink(filepath.Join(secret, "release"), filepath.Join(jdk, "release")))
	_, ok := readRelease("", jdk)
	require.False(t, ok)
	require.Equal(t, "", javaRuntimeOf(Process{Exe: exe}).Source)

	// a directory on the way is a symlink
	require.NoError(t, os.Symlink(secret, filepath.Join(base, "jdk-b")))
	_, ok = readRelease("", filepath.Join(base, "jdk-b"))
	require.False(t, ok)

	// a directory named release is not a file
	jdkC := filepath.Join(base, "jdk-c")
	require.NoError(t, os.MkdirAll(filepath.Join(jdkC, "release"), 0o755))
	_, ok = readRelease("", jdkC)
	require.False(t, ok)

	// a relative home is refused
	_, ok = readRelease("", "jdk-c")
	require.False(t, ok)

	// an oversized file is read up to the cap
	jdkD := filepath.Join(base, "jdk-d")
	writeJDK(t, jdkD, "IMPLEMENTOR=\"Amazon.com Inc.\"\n"+strings.Repeat("#\n", maxReleaseBytes)+"JAVA_VERSION=\"99\"\n")
	rel, ok := readRelease("", jdkD)
	require.True(t, ok)
	require.Equal(t, map[string]string{"IMPLEMENTOR": "Amazon.com Inc."}, rel)
}

func TestIsJava(t *testing.T) {
	require.True(t, isJava(Process{Exe: "/usr/lib/jvm/x/bin/java"}))
	require.True(t, isJava(Process{Comm: "java"}))
	require.True(t, isJava(Process{Exe: `C:\Program Files\Java\jdk-17\bin\java.exe`}))
	require.True(t, isJava(Process{Comm: "JAVAW.EXE"}))
	require.False(t, isJava(Process{Exe: "/usr/bin/javac", Comm: "javac"}))
	require.False(t, isJava(Process{Exe: `C:\x\notjava.exe`}))
}

// Scan reports the runtime of a java item from its lowest-PID process,
// reading the release file under /proc/<pid>/root.
func TestScanReportsJavaVendor(t *testing.T) {
	root := t.TempDir()
	old := int64(100)
	now := boot.Add(time.Hour)
	jar := func(name string) string { return "java\x00-jar\x00/opt/" + name + "\x00" }
	proctest.WriteProc(t, root, 1, 0, "systemd", "/sbin/init", "/", "init\x00", 0, 0, 1, 0)
	proctest.WriteProc(t, root, 20, 1, "java", "/opt/java/openjdk/bin/java", "/", jar("orders.jar"), 0, 0, old, 0)
	proctest.WriteProc(t, root, 21, 1, "java", "/usr/lib/jvm/zulu17/bin/java", "/", jar("orders.jar"), 0, 0, old, 0)
	proctest.WriteProc(t, root, 30, 1, "java", "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "/", jar("billing.jar"), 0, 0, old, 0)
	proctest.WriteProc(t, root, 40, 1, "java", "/usr/bin/java", "/", jar("plain.jar"), 0, 0, old, 0)
	proctest.WriteProc(t, root, 50, 1, "node", "/usr/bin/node", "/srv", "node\x00/srv/a.js\x00", 0, 0, old, 0)
	// pid 20 runs in a container whose JDK has a release file
	writeJDK(t, filepath.Join(root, "20", "root", "opt", "java", "openjdk"),
		"IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"17.0.9\"\n")

	s := Scanner{FS: testFS(root), LongRunning: 5 * time.Minute, Now: func() time.Time { return now }}
	items, _, err := s.Scan()
	require.NoError(t, err)
	got := map[string][3]string{}
	for _, it := range items {
		got[it.Kind+"|"+it.Identity] = [3]string{it.Vendor, it.Version, it.VendorSource}
	}
	require.Equal(t, map[string][3]string{
		"java|orders.jar":  {vendorTemurin, "17.0.9", agentproto.VendorSourceRelease},
		"java|billing.jar": {vendorDebian, "17", agentproto.VendorSourcePath},
		"java|plain.jar":   {"", "", ""},
		"node|/srv/a.js":   {"", "", ""},
	}, got)
}
