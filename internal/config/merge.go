package config

import (
	"fmt"
	"reflect"
	"slices"
	"sort"

	"go.yaml.in/yaml/v3"
	"uptight.io/uptight/internal/secrets"
)

// UIFile is the File recorded on every item owned by the web UI.
const UIFile = "ui"

// Kind describes one UI-editable config kind.
type Kind struct {
	Slug    string // URL slug
	DB      string // kind stored in the database
	Item    string // item kind used by Validate
	YAMLKey string // top-level YAML key
}

// UIKinds lists the kinds the web UI can edit, in display order.
var UIKinds = []Kind{
	{"checks", "check", "check", "checks"},
	{"channels", "channel", "channel", "channels"},
	{"alert-rules", "alert_rule", "rule", "alert_rules"},
	{"escalations", "escalation", "escalation", "escalations"},
	{"oncall", "oncall", "oncall", "oncall"},
	{"services", "service", "service", "services"},
	{"discovery-rules", "discovery_rule", "discovery_rule", "discovery"},
	{"tag-rules", "tag_rule", "tag_rule", "tag_rules"},
	{"maintenance", "maintenance", "maintenance", "maintenance"},
	{"status-pages", "status_page", "status_page", "status_pages"},
}

func KindBySlug(slug string) (Kind, bool) {
	for _, k := range UIKinds {
		if k.Slug == slug {
			return k, true
		}
	}
	return Kind{}, false
}

func KindByDB(db string) (Kind, bool) {
	for _, k := range UIKinds {
		if k.DB == db {
			return k, true
		}
	}
	return Kind{}, false
}

func unknownKind(kind string) error { return fmt.Errorf("unknown config kind %q", kind) }

// DecodeObject strictly decodes one object body (a YAML or JSON mapping with
// no top-level key) of the given DB kind. Items carry File == UIFile.
func DecodeObject(kind string, body []byte) (*Config, error) {
	k, ok := KindByDB(kind)
	if !ok {
		return nil, unknownKind(kind)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", UIFile, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: object must be a mapping", UIFile)
	}
	obj := doc.Content[0]
	str := func(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
	seq := func(n *yaml.Node) *yaml.Node {
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{n}}
	}
	mapping := func(kv ...*yaml.Node) *yaml.Node {
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: kv}
	}
	var wrapped *yaml.Node
	if kind == "discovery_rule" {
		wrapped = mapping(str("discovery"), mapping(str("rules"), seq(obj)))
	} else {
		wrapped = mapping(str(k.YAMLKey), seq(obj))
	}
	data, err := yaml.Marshal(wrapped)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", UIFile, err)
	}
	cfg, _, _, err := LoadBytes(data, UIFile)
	return cfg, err
}

// Object is one named item of a config kind.
type Object struct {
	Kind, Name, File string
	Value            any
}

// Objects returns the items of a DB kind in config order.
func Objects(cfg *Config, kind string) []Object {
	var out []Object
	switch kind {
	case "check":
		for _, v := range cfg.Checks {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "channel":
		for _, v := range cfg.Channels {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "alert_rule":
		for _, v := range cfg.AlertRules {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "service":
		for _, v := range cfg.Services {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "discovery_rule":
		for _, v := range cfg.Discovery.Rules {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "tag_rule":
		for _, v := range cfg.TagRules {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "maintenance":
		for _, v := range cfg.Maintenance {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "status_page":
		for _, v := range cfg.StatusPages {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "escalation":
		for _, v := range cfg.Escalations {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	case "oncall":
		for _, v := range cfg.OnCall {
			out = append(out, Object{kind, v.Name, v.File, v})
		}
	}
	return out
}

// Superseded is a UI item dropped because git defines the same (kind, name).
type Superseded struct{ Kind, Name, GitFile string }

// Merge returns a new Config holding the git items followed by the UI items
// whose (kind, name) git does not define. Defaults, discovery severities,
// discovery.disk, discovery.cpu, discovery.memory, discovery.io, agent
// checks, maintenance_announce, agent_upgrades, vulnerability_alerts,
// vulnerability_remediation and daily_digest come
// from git only. No
// slice aliases git or ui.
func Merge(git, ui *Config) (*Config, []Superseded) {
	out := &Config{
		Defaults:            git.Defaults,
		AgentChecks:         slices.Concat(git.AgentChecks),
		MaintenanceAnnounce: slices.Clone(git.MaintenanceAnnounce),
		AgentUpgrades:       cloneAgentUpgrades(git.AgentUpgrades),
		VulnerabilityAlerts: cloneVulnerabilityAlerts(git.VulnerabilityAlerts),
		DailyDigest:         cloneDailyDigest(git.DailyDigest),
		Sources:             cloneSources(git.Sources),
		Discovery: Discovery{Severity: git.Discovery.Severity, Disk: git.Discovery.Disk,
			CPU: git.Discovery.CPU, Memory: git.Discovery.Memory, IO: git.Discovery.IO},
	}
	out.VulnerabilityRemediation = cloneVulnerabilityRemediation(git.VulnerabilityRemediation)
	var sup []Superseded
	clash := func(kind string, gitCfg *Config) map[string]string {
		m := map[string]string{}
		for _, o := range Objects(gitCfg, kind) {
			if _, dup := m[o.Name]; !dup {
				m[o.Name] = o.File
			}
		}
		return m
	}
	// keep filters the UI items of one kind and records the clashes.
	keep := func(kind string) func(name string) bool {
		g := clash(kind, git)
		return func(name string) bool {
			if f, ok := g[name]; ok {
				sup = append(sup, Superseded{kind, name, f})
				return false
			}
			return true
		}
	}
	k := keep("check")
	out.Checks = slices.Concat(git.Checks, slices.DeleteFunc(slices.Clone(ui.Checks), func(v Check) bool { return !k(v.Name) }))
	k = keep("channel")
	out.Channels = slices.Concat(git.Channels, slices.DeleteFunc(slices.Clone(ui.Channels), func(v Channel) bool { return !k(v.Name) }))
	k = keep("alert_rule")
	out.AlertRules = slices.Concat(git.AlertRules, slices.DeleteFunc(slices.Clone(ui.AlertRules), func(v AlertRule) bool { return !k(v.Name) }))
	k = keep("service")
	out.Services = slices.Concat(git.Services, slices.DeleteFunc(slices.Clone(ui.Services), func(v Service) bool { return !k(v.Name) }))
	k = keep("discovery_rule")
	out.Discovery.Rules = slices.Concat(git.Discovery.Rules, slices.DeleteFunc(slices.Clone(ui.Discovery.Rules), func(v DiscoveryRule) bool { return !k(v.Name) }))
	k = keep("tag_rule")
	out.TagRules = slices.Concat(git.TagRules, slices.DeleteFunc(slices.Clone(ui.TagRules), func(v TagRule) bool { return !k(v.Name) }))
	k = keep("maintenance")
	out.Maintenance = slices.Concat(git.Maintenance, slices.DeleteFunc(slices.Clone(ui.Maintenance), func(v Maintenance) bool { return !k(v.Name) }))
	k = keep("status_page")
	out.StatusPages = slices.Concat(git.StatusPages, slices.DeleteFunc(slices.Clone(ui.StatusPages), func(v StatusPage) bool { return !k(v.Name) }))
	k = keep("escalation")
	out.Escalations = slices.Concat(git.Escalations, slices.DeleteFunc(slices.Clone(ui.Escalations), func(v Escalation) bool { return !k(v.Name) }))
	k = keep("oncall")
	out.OnCall = slices.Concat(git.OnCall, slices.DeleteFunc(slices.Clone(ui.OnCall), func(v OnCall) bool { return !k(v.Name) }))
	sort.Slice(sup, func(i, j int) bool {
		if sup[i].Kind != sup[j].Kind {
			return sup[i].Kind < sup[j].Kind
		}
		return sup[i].Name < sup[j].Name
	})
	return out, sup
}

// SecretNames returns the distinct ${secret:name} names referenced by any
// string in obj, sorted.
func SecretNames(obj any) []string {
	seen := map[string]bool{}
	var out []string
	walkStrings(reflect.ValueOf(obj), "", func(_, s string) {
		for _, n := range secrets.Refs(s) {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	})
	sort.Strings(out)
	return out
}
