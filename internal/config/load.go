package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"uptight.io/uptight/internal/agentproto"
)

type fileDoc struct {
	Defaults   *Defaults   `yaml:"defaults,omitempty"`
	Checks     []Check     `yaml:"checks,omitempty"`
	Channels   []Channel   `yaml:"channels,omitempty"`
	AlertRules []AlertRule `yaml:"alert_rules,omitempty"`

	Services    []Service     `yaml:"services,omitempty"`
	TagRules    []TagRule     `yaml:"tag_rules,omitempty"`
	Discovery   *Discovery    `yaml:"discovery,omitempty"`
	AgentChecks []AgentCheck  `yaml:"agent_checks,omitempty"`
	Maintenance []Maintenance `yaml:"maintenance,omitempty"`
	StatusPages []StatusPage  `yaml:"status_pages,omitempty"`
	Escalations []Escalation  `yaml:"escalations,omitempty"`
	OnCall      []OnCall      `yaml:"oncall,omitempty"`

	MaintenanceAnnounce StringList `yaml:"maintenance_announce,omitempty"`

	AgentUpgrades []AgentUpgradeRing `yaml:"agent_upgrades,omitempty"`

	VulnerabilityAlerts *VulnerabilityAlerts `yaml:"vulnerability_alerts,omitempty"`

	VulnerabilityRemediation *VulnerabilityRemediation `yaml:"vulnerability_remediation,omitempty"`

	DailyDigest *DailyDigest `yaml:"daily_digest,omitempty"`

	Sources []Source `yaml:"sources,omitempty"`
}

// LoadFile decodes one config file strictly. rel is recorded as the File of
// every item and prefixes every error.
func LoadFile(path, rel string) (*Config, error) {
	cfg, _, _, err := loadFile(path, rel)
	return cfg, err
}

// loadFile reads path and decodes it with LoadBytes; it also reports whether the file defines defaults and discovery.
func loadFile(path, rel string) (*Config, bool, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, false, fmt.Errorf("%s: %w", rel, err)
	}
	return LoadBytes(data, rel)
}

// LoadBytes decodes one config document strictly. rel is recorded as the File
// of every item and prefixes every error. It also reports whether the
// document defines defaults and discovery.
func LoadBytes(data []byte, rel string) (*Config, bool, bool, error) {
	var doc fileDoc
	if err := DecodeStrict(data, &doc); err != nil {
		return nil, false, false, fmt.Errorf("%s: %w", rel, err)
	}
	cfg := &Config{Checks: doc.Checks, Channels: doc.Channels, AlertRules: doc.AlertRules,
		Services: doc.Services, TagRules: doc.TagRules, AgentChecks: doc.AgentChecks,
		Maintenance: doc.Maintenance, StatusPages: doc.StatusPages,
		Escalations: doc.Escalations, OnCall: doc.OnCall,
		MaintenanceAnnounce: doc.MaintenanceAnnounce, AgentUpgrades: doc.AgentUpgrades,
		VulnerabilityAlerts: doc.VulnerabilityAlerts, Sources: doc.Sources,
		VulnerabilityRemediation: doc.VulnerabilityRemediation,
		DailyDigest:              doc.DailyDigest}
	if doc.Defaults != nil {
		cfg.Defaults = *doc.Defaults
	}
	for i := range cfg.Checks {
		cfg.Checks[i].File = rel
	}
	for i := range cfg.Channels {
		cfg.Channels[i].File = rel
	}
	for i := range cfg.AlertRules {
		cfg.AlertRules[i].File = rel
	}
	for i := range cfg.Services {
		cfg.Services[i].File = rel
	}
	for i := range cfg.TagRules {
		cfg.TagRules[i].File = rel
	}
	for i := range cfg.AgentChecks {
		cfg.AgentChecks[i].File = rel
	}
	for i := range cfg.Maintenance {
		cfg.Maintenance[i].File = rel
	}
	for i := range cfg.StatusPages {
		cfg.StatusPages[i].File = rel
	}
	for i := range cfg.Escalations {
		cfg.Escalations[i].File = rel
	}
	for i := range cfg.OnCall {
		cfg.OnCall[i].File = rel
	}
	for i := range cfg.AgentUpgrades {
		cfg.AgentUpgrades[i].File = rel
	}
	for i := range cfg.Sources {
		cfg.Sources[i].File = rel
	}
	if cfg.VulnerabilityAlerts != nil {
		cfg.VulnerabilityAlerts.File = rel
	}
	if cfg.VulnerabilityRemediation != nil {
		cfg.VulnerabilityRemediation.File = rel
	}
	if cfg.DailyDigest != nil {
		cfg.DailyDigest.File = rel
	}
	if doc.Discovery != nil {
		cfg.Discovery = *doc.Discovery
		for i := range cfg.Discovery.Rules {
			cfg.Discovery.Rules[i].File = rel
		}
	}
	return cfg, doc.Defaults != nil, doc.Discovery != nil, nil
}

// LoadDir loads every *.yaml/*.yml under dir (recursively, lexical order,
// skipping dot-directories) and concatenates the lists.
func LoadDir(dir string) (*Config, error) {
	out := &Config{}
	defaultsFile, severityFile, diskFile, announceFile, upgradesFile, vulnFile := "", "", "", "", "", ""
	remediationFile, digestFile := "", ""
	hostFile := map[string]string{} // host kind -> the file defining discovery.<kind>
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(d.Name())
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		cfg, hasDefaults, hasDiscovery, err := loadFile(path, rel)
		if err != nil {
			return err
		}
		if hasDefaults {
			if defaultsFile != "" {
				return fmt.Errorf("defaults defined in both %s and %s", defaultsFile, rel)
			}
			defaultsFile = rel
			out.Defaults = cfg.Defaults
		}
		if len(cfg.MaintenanceAnnounce) > 0 {
			if announceFile != "" {
				return fmt.Errorf("maintenance_announce defined in both %s and %s", announceFile, rel)
			}
			announceFile = rel
			out.MaintenanceAnnounce = cfg.MaintenanceAnnounce
		}
		if len(cfg.AgentUpgrades) > 0 {
			// Ring order decides membership and after must name an
			// earlier ring, so the list lives in one file.
			if upgradesFile != "" {
				return fmt.Errorf("agent_upgrades defined in both %s and %s", upgradesFile, rel)
			}
			upgradesFile = rel
			out.AgentUpgrades = cfg.AgentUpgrades
		}
		if cfg.VulnerabilityAlerts != nil {
			if vulnFile != "" {
				return fmt.Errorf("vulnerability_alerts defined in both %s and %s", vulnFile, rel)
			}
			vulnFile = rel
			out.VulnerabilityAlerts = cfg.VulnerabilityAlerts
		}
		if cfg.VulnerabilityRemediation != nil {
			if remediationFile != "" {
				return fmt.Errorf("vulnerability_remediation defined in both %s and %s", remediationFile, rel)
			}
			remediationFile = rel
			out.VulnerabilityRemediation = cfg.VulnerabilityRemediation
		}
		if cfg.DailyDigest != nil {
			if digestFile != "" {
				return fmt.Errorf("daily_digest defined in both %s and %s", digestFile, rel)
			}
			digestFile = rel
			out.DailyDigest = cfg.DailyDigest
		}
		if hasDiscovery {
			if len(cfg.Discovery.Severity) > 0 {
				if severityFile != "" {
					return fmt.Errorf("discovery.severity defined in both %s and %s", severityFile, rel)
				}
				severityFile = rel
				out.Discovery.Severity = cfg.Discovery.Severity
			}
			if cfg.Discovery.Disk != nil {
				if diskFile != "" {
					return fmt.Errorf("discovery.disk defined in both %s and %s", diskFile, rel)
				}
				diskFile = rel
				out.Discovery.Disk = cfg.Discovery.Disk
			}
			for _, k := range agentproto.HostKinds {
				p := cfg.Discovery.Host(k)
				if p == nil {
					continue
				}
				if f, ok := hostFile[k]; ok {
					return fmt.Errorf("discovery.%s defined in both %s and %s", k, f, rel)
				}
				hostFile[k] = rel
				out.Discovery.setHost(k, p)
			}
			out.Discovery.Rules = append(out.Discovery.Rules, cfg.Discovery.Rules...)
		}
		out.Checks = append(out.Checks, cfg.Checks...)
		out.Sources = append(out.Sources, cfg.Sources...)
		out.Services = append(out.Services, cfg.Services...)
		out.TagRules = append(out.TagRules, cfg.TagRules...)
		out.AgentChecks = append(out.AgentChecks, cfg.AgentChecks...)
		out.Channels = append(out.Channels, cfg.Channels...)
		out.AlertRules = append(out.AlertRules, cfg.AlertRules...)
		out.Maintenance = append(out.Maintenance, cfg.Maintenance...)
		out.StatusPages = append(out.StatusPages, cfg.StatusPages...)
		out.Escalations = append(out.Escalations, cfg.Escalations...)
		out.OnCall = append(out.OnCall, cfg.OnCall...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
