// Package secrets resolves ${secret:name} references and scrubs known secret
// values out of strings.
package secrets

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Resolver looks up a secret by name.
type Resolver interface {
	Lookup(name string) (string, bool)
}

type resolver struct {
	file map[string]string
}

// NewResolver returns a Resolver reading env vars first, then secretsFile.
// An empty path means env only.
func NewResolver(secretsFile string) (Resolver, error) {
	r := &resolver{}
	if secretsFile == "" {
		return r, nil
	}
	data, err := os.ReadFile(secretsFile)
	if err != nil {
		return nil, fmt.Errorf("secrets_file: %w", err)
	}
	if err := yaml.Unmarshal(data, &r.file); err != nil {
		return nil, fmt.Errorf("secrets_file %s: %w", secretsFile, err)
	}
	return r, nil
}

func (r *resolver) Lookup(name string) (string, bool) {
	if v, ok := os.LookupEnv(EnvName(name)); ok {
		return v, true
	}
	v, ok := r.file[name]
	return v, ok
}

// Values returns every secret value r knows: those of the secrets file and
// of the UPTIGHT_SECRET_* environment variables, for scrubbing text no
// reference names (such as what a container printed).
func (r *resolver) Values() []string {
	var out []string
	for _, v := range r.file {
		out = append(out, v)
	}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, envPrefix) {
			out = append(out, v)
		}
	}
	return out
}

// AllValues returns every secret value r knows when it can list them (a
// Resolver from NewResolver, or any with a Values() []string method), else
// none.
func AllValues(r Resolver) []string {
	if l, ok := r.(interface{ Values() []string }); ok {
		return l.Values()
	}
	return nil
}

const envPrefix = "UPTIGHT_SECRET_"

// EnvName is the environment variable that supplies the named secret.
func EnvName(name string) string {
	var b strings.Builder
	b.WriteString(envPrefix)
	for _, c := range strings.ToUpper(name) {
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

var refRe = regexp.MustCompile(`\$\{secret:([A-Za-z0-9._-]+)\}`)

// Refs returns the secret names referenced in s, in order of appearance.
func Refs(s string) []string {
	var out []string
	for _, m := range refRe.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

var wholeRefRe = regexp.MustCompile(`^\$\{secret:[A-Za-z0-9._-]+\}$`)

// IsRef reports whether s is exactly one ${secret:name} reference.
func IsRef(s string) bool { return wholeRefRe.MatchString(s) }

// Expand replaces every ${secret:name} in s using r.
func Expand(s string, r Resolver) (string, error) {
	var firstErr error
	out := refRe.ReplaceAllStringFunc(s, func(m string) string {
		name := refRe.FindStringSubmatch(m)[1]
		v, ok := r.Lookup(name)
		if !ok {
			if firstErr == nil {
				firstErr = fmt.Errorf("secret %q not found (set %s or add it to secrets_file)", name, EnvName(name))
			}
			return m
		}
		return v
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}

// Scrubber replaces known secret values with [redacted].
type Scrubber struct {
	r *strings.Replacer
}

// NewScrubber builds a Scrubber; values shorter than 4 characters are ignored.
func NewScrubber(values []string) *Scrubber {
	seen := map[string]bool{}
	var forms []string
	for _, v := range values {
		if len(v) < 4 {
			continue
		}
		for _, f := range []string{v, url.QueryEscape(v), url.PathEscape(v)} {
			if !seen[f] {
				seen[f] = true
				forms = append(forms, f)
			}
		}
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	pairs := make([]string, 0, 2*len(forms))
	for _, f := range forms {
		pairs = append(pairs, f, "[redacted]")
	}
	return &Scrubber{r: strings.NewReplacer(pairs...)}
}

// Scrub redacts every known secret value in s. A nil Scrubber returns s.
func (sc *Scrubber) Scrub(s string) string {
	if sc == nil {
		return s
	}
	return sc.r.Replace(s)
}
