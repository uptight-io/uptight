package discover

import (
	"bufio"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// NixStoreCmd lists the NixOS system closure. It is the only command the
// agent runs to collect packages, and only on NixOS.
var NixStoreCmd = Cmd{Name: "nix-store", Args: []string{"--query", "--requisites", "/run/current-system"},
	UID: -1, GID: -1, Timeout: 60 * time.Second}

// nixStorePath is a store path: /nix/store/<32 nix-base32 chars>-<name>.
var nixStorePath = regexp.MustCompile(`^/nix/store/[0-9a-df-np-sv-z]{32}-(.+)$`)

// nixOutputSuffixes are the derivation output names cut from the end of a
// version; longer suffixes come first.
var nixOutputSuffixes = []string{"-modules-shrunk", "-devdoc", "-modules", "-static", "-debug",
	"-info", "-bin", "-dev", "-out", "-lib", "-doc", "-man"}

// nixDroppedPrefixes name store paths that are system configuration, not
// packages.
var nixDroppedPrefixes = []string{"nixos-system-", "unit-", "etc-", "system-", "X-"}

// SplitNixName splits a store name (the part after the hash) into package
// name and version with vulnix's rule: the version starts at the first "-"
// followed by a digit. A trailing output suffix (-bin, -dev, -man, ...) is
// cut from the version. ok is false for a name without a version and for
// system configuration paths (nixos-system-, unit-, etc-, system-, X-).
func SplitNixName(storeName string) (name, version string, ok bool) {
	for _, p := range nixDroppedPrefixes {
		if strings.HasPrefix(storeName, p) {
			return "", "", false
		}
	}
	i := -1
	for j := 0; j+1 < len(storeName); j++ {
		if storeName[j] == '-' && storeName[j+1] >= '0' && storeName[j+1] <= '9' {
			i = j
			break
		}
	}
	if i <= 0 {
		return "", "", false
	}
	name, version = storeName[:i], storeName[i+1:]
	for _, s := range nixOutputSuffixes {
		if v, cut := strings.CutSuffix(version, s); cut {
			version = v
			break
		}
	}
	if version == "" {
		return "", "", false
	}
	return name, version, true
}

// ParseNixStorePaths reads `nix-store --query --requisites` output, one
// store path per line, and returns the packages with a version,
// deduplicated on (Name, Version), sorted, and capped at
// agentproto.MaxPackages (truncated reports a cut). Lines that are not
// store paths are skipped. The error is only a read error.
func ParseNixStorePaths(r io.Reader) (pkgs []agentproto.Package, truncated bool, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	seen := map[agentproto.Package]bool{}
	for sc.Scan() {
		m := nixStorePath.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		name, version, ok := SplitNixName(m[1])
		if !ok {
			continue
		}
		p := agentproto.Package{Name: name, Version: version}
		if seen[p] || !PackageFieldsOK(p) {
			continue
		}
		seen[p] = true
		pkgs = append(pkgs, p)
	}
	if err := sc.Err(); err != nil {
		return nil, false, err
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Version < pkgs[j].Version
	})
	if len(pkgs) > agentproto.MaxPackages {
		pkgs, truncated = pkgs[:agentproto.MaxPackages], true
	}
	return pkgs, truncated, nil
}
