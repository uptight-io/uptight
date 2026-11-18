package discover

import (
	"bufio"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// maxDpkgLine is the longest status file line read; a longer line is
// skipped whole.
const maxDpkgLine = 1 << 20

// dpkgKeptStates are the dpkg states whose files are (or may be) on disk:
// every state but not-installed and config-files. A package being
// installed, upgraded or removed, or left broken by a failed apt run, still
// has files that can be vulnerable.
var dpkgKeptStates = map[string]bool{
	"installed": true, "triggers-pending": true, "triggers-awaited": true, "half-configured": true,
	"unpacked": true, "half-installed": true,
}

// dpkgWants and dpkgFlags are the selection and error-flag words of a
// valid Status field.
var (
	dpkgWants = map[string]bool{"install": true, "hold": true, "deinstall": true, "purge": true, "unknown": true}
	dpkgFlags = map[string]bool{"ok": true, "reinstreq": true}
)

// ParseDpkgStatus reads /var/lib/dpkg/status (deb822 stanzas split by blank
// lines) and returns the installed packages, sorted by (Name, Arch).
//
// A stanza counts when its Status is "<want> <flag> <state>" with any want
// (install, hold, deinstall, purge, unknown: a package marked for removal
// is still on disk), flag ok or reinstreq, and any state but not-installed
// and config-files (installed, unpacked, half-installed, half-configured,
// triggers-awaited, triggers-pending). Continuation lines (a leading space or tab) are skipped.
// A Source equal to the Package, or a source version equal to the Version,
// is stored as "". Entries with a field over the protocol limits are
// dropped. At most agentproto.MaxPackages are returned; truncated reports
// that more were installed. The error is only a read error.
func ParseDpkgStatus(r io.Reader) (pkgs []agentproto.Package, truncated bool, err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var cur dpkgStanza
	flush := func() {
		if p, ok := cur.pkg(); ok {
			if len(pkgs) >= agentproto.MaxPackages {
				truncated = true
			} else {
				pkgs = append(pkgs, p)
			}
		}
		cur = dpkgStanza{}
	}
	for {
		line, long, rerr := readLine(br)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return nil, false, rerr
		}
		switch {
		case long:
			// skipped whole
		case line == "":
			flush()
		case line[0] == ' ' || line[0] == '\t':
			// continuation of a multi-line field
		default:
			cur.field(line)
		}
		if rerr != nil { // io.EOF
			flush()
			break
		}
		if truncated {
			break
		}
	}
	sort.SliceStable(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Arch < pkgs[j].Arch
	})
	return pkgs, truncated, nil
}

// readLine returns the next line without its newline. long reports a line
// over maxDpkgLine, whose content is dropped. At the end of input it returns
// the last (possibly empty) line with io.EOF.
func readLine(br *bufio.Reader) (line string, long bool, err error) {
	var b []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return string(b), long, err
		}
		if !long {
			b = append(b, frag...)
			if len(b) > maxDpkgLine {
				long, b = true, nil
			}
		}
		if !isPrefix {
			return string(b), long, nil
		}
	}
}

type dpkgStanza struct {
	name, status, version, arch, source, sourceVersion string
}

func (s *dpkgStanza) field(line string) {
	k, v, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	v = strings.TrimSpace(v)
	switch strings.ToLower(k) {
	case "package":
		s.name = v
	case "status":
		s.status = v
	case "version":
		s.version = v
	case "architecture":
		s.arch = v
	case "source":
		name, ver, _ := strings.Cut(v, " ")
		s.source = name
		ver = strings.TrimSpace(ver)
		if strings.HasPrefix(ver, "(") && strings.HasSuffix(ver, ")") {
			s.sourceVersion = strings.TrimSpace(ver[1 : len(ver)-1])
		}
	}
}

func (s *dpkgStanza) pkg() (agentproto.Package, bool) {
	if s.name == "" || s.version == "" {
		return agentproto.Package{}, false
	}
	st := strings.Fields(s.status)
	if len(st) != 3 || !dpkgWants[st[0]] || !dpkgFlags[st[1]] || !dpkgKeptStates[st[2]] {
		return agentproto.Package{}, false
	}
	p := agentproto.Package{Name: s.name, Version: s.version, Arch: s.arch, Source: s.source, SourceVersion: s.sourceVersion}
	if p.Source == p.Name {
		p.Source = ""
	}
	if p.SourceVersion == p.Version {
		p.SourceVersion = ""
	}
	if !PackageFieldsOK(p) {
		return agentproto.Package{}, false
	}
	return p, true
}

// PackageFieldsOK reports whether p's fields are within the protocol limits
// (agentproto.MaxPackageField, MaxPackageArch).
func PackageFieldsOK(p agentproto.Package) bool {
	return len(p.Name) <= agentproto.MaxPackageField && len(p.Version) <= agentproto.MaxPackageField &&
		len(p.Source) <= agentproto.MaxPackageField && len(p.SourceVersion) <= agentproto.MaxPackageField &&
		len(p.Arch) <= agentproto.MaxPackageArch
}
