package config

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/testutil"
)

type staticSecrets map[string]string

func (s staticSecrets) Lookup(name string) (string, bool) {
	v, ok := s[name]
	return v, ok
}

// Each New channel template, with its name and empty required values filled
// in, is a valid channel. The UI-only rules are tested in internal/server.
func TestWebChannelTemplatesValidate(t *testing.T) {
	tmpls := testutil.WebChannelTemplates(t)
	types := slices.Sorted(maps.Keys(tmpls))
	require.Equal(t, []string{"email", "pushover", "slack", "webhook"}, types)

	res := staticSecrets(testutil.WebChannelTemplateSecrets)
	for _, typ := range types {
		t.Run(typ, func(t *testing.T) {
			spec := testutil.FillWebChannelTemplate(t, typ, tmpls[typ])
			cfg, err := DecodeObject("channel", []byte(spec))
			require.NoError(t, err, spec)
			require.Len(t, cfg.Channels, 1)
			require.Equal(t, typ, cfg.Channels[0].Type)
			warns, err := Validate(cfg, ValidateOptions{Secrets: res, StrictSecrets: true, SkipRefs: true})
			require.NoError(t, err, spec)
			for _, w := range warns { // config-wide warnings, such as no catch-all rule, are not the template's
				require.NotContains(t, w, `channel "t-`+typ+`"`)
			}
		})
	}
}

// The New tag rule form's runs template, with its name filled in, is a valid
// tag rule.
func TestWebTagRuleTemplatesValidate(t *testing.T) {
	tmpls := testutil.WebTemplates(t, "tag-rules")
	require.Equal(t, []string{"rule", "runs"}, slices.Sorted(maps.Keys(tmpls)))

	spec := tmpls["runs"]
	require.True(t, strings.HasPrefix(spec, "name:\n"), spec)
	spec = strings.Replace(spec, "name:\n", "name: t-runs\n", 1)
	cfg, err := DecodeObject("tag_rule", []byte(spec))
	require.NoError(t, err, spec)
	require.Len(t, cfg.TagRules, 1)
	require.Equal(t, StringList{"pm2", "node", "java"}, cfg.TagRules[0].Match.Runs)
	require.Equal(t, map[string]string{"role": "app"}, cfg.TagRules[0].Tags)
	_, err = Validate(cfg, ValidateOptions{SkipRefs: true})
	require.NoError(t, err, spec)
}

// Each New check template, with its name and empty required values filled in
// and its commented basic_auth and cert examples uncommented, is a valid check
// with no warning.
// runFromUncomment uncomments the run_from example of a New check template.
var runFromUncomment = regexp.MustCompile(`(?m)^# ((?:run_from:|  agents:|  central:|  quorum:).*)$`)

func TestWebCheckTemplatesValidate(t *testing.T) {
	tmpls := testutil.WebCheckTemplates(t)
	types := slices.Sorted(maps.Keys(tmpls))
	require.Equal(t, []string{"cert", "dns", "http", "http-flow", "ping", "tcp"}, types)

	res := staticSecrets{"http_basic_password": "pw-1234"}
	uncomment := regexp.MustCompile(`(?m)^# ((?:basic_auth:|  username:|  password:|cert:|  warn_days:).*)$`)
	for _, typ := range types {
		t.Run(typ, func(t *testing.T) {
			spec := tmpls[typ]
			require.True(t, strings.HasPrefix(spec, "name:\ntype: "+typ+"\n"), spec)
			spec = strings.Replace(spec, "name:\n", "name: t-"+typ+"\n", 1)
			spec = strings.ReplaceAll(spec, "url: https://\n", "url: https://example.com/\n")
			spec = strings.ReplaceAll(spec, "- get: https://\n", "- get: https://example.com/\n")
			spec = strings.ReplaceAll(spec, "host:\n", "host: example.com\n")
			spec = uncomment.ReplaceAllString(spec, "$1")

			cfg, err := DecodeObject("check", []byte(spec))
			require.NoError(t, err, spec)
			require.Len(t, cfg.Checks, 1)
			c := cfg.Checks[0]
			require.Equal(t, typ, c.Type)
			warns, err := Validate(cfg, ValidateOptions{Secrets: res, StrictSecrets: true, SkipRefs: true})
			require.NoError(t, err, spec)
			for _, w := range warns { // config-wide warnings are not the template's
				require.NotContains(t, w, `check "t-`+typ+`"`)
			}
			// The commented run_from example (every outside type but ping),
			// uncommented, is valid too.
			if typ == "ping" {
				require.NotContains(t, spec, "run_from")
			} else {
				rf := runFromUncomment.ReplaceAllString(spec, "$1")
				require.NotEqual(t, spec, rf, "run_from example in %s", typ)
				rcfg, err := DecodeObject("check", []byte(rf))
				require.NoError(t, err, rf)
				rc := rcfg.Checks[0]
				require.NotNil(t, rc.RunFrom, rf)
				require.Equal(t, StringList{"app-qa-01*"}, rc.RunFrom.Agents.Host)
				require.False(t, rc.RunFrom.Central)
				require.Equal(t, 1, *rc.RunFrom.Quorum)
				warns, err := Validate(rcfg, ValidateOptions{Secrets: res, StrictSecrets: true, SkipRefs: true})
				require.NoError(t, err, rf)
				for _, w := range warns {
					require.NotContains(t, w, `check "t-`+typ+`"`)
				}
			}
			switch typ {
			case "http", "http-flow":
				require.NotNil(t, c.BasicAuth, spec)
				require.Equal(t, "monitor", c.BasicAuth.Username)
			case "cert":
				require.NotNil(t, c.Cert, spec)
				require.NotNil(t, c.Cert.WarnDays, spec)
				require.Equal(t, 14, *c.Cert.WarnDays)
			}
		})
	}
}
