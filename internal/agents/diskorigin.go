package agents

import "github.com/brandonmc21/uptight/internal/config"

// Where a disk check's thresholds come from. Compute layers the effective
// thresholds field by field: the built-in values (config.DefaultDisk), then
// discovery.disk, then the one level specific to the check — the watch rule
// of a discovered disk, the agent_checks entry of an agent check, or the
// data source of a source's disk. A decision only decides whether a disk is
// watched; it never carries thresholds, so it is never an origin: a disk a
// decision watches takes the thresholds of the first matching watch rule,
// as Compute does.
const (
	// DiskFromDefault: no check-specific level sets a threshold; the
	// values are the built-in ones, or discovery.disk's where it sets them.
	DiskFromDefault = "default"
	// DiskFromRule: the discovery rule that put (or, after a decision,
	// would put) the disk under watch sets at least one threshold.
	DiskFromRule = "discovery_rule"
	// DiskFromAgentCheck: the agent_checks entry of the check sets at
	// least one threshold.
	DiskFromAgentCheck = "agent_check"
	// DiskFromDataSource: the data source (sources[].disk) sets at least
	// one threshold. Set by the server, which knows the sources.
	DiskFromDataSource = "data_source"

	// DiscoveryDiskName is DiskOrigin.Name of a DiskFromDefault origin
	// when the discovery.disk block sets at least one threshold.
	DiscoveryDiskName = "discovery.disk"
)

// DiskOrigin is where a disk check's thresholds come from: the most
// specific config level that sets at least one of the four thresholds.
// Levels below it fill the fields it leaves unset.
type DiskOrigin struct {
	// Source is one of the DiskFrom* constants.
	Source string
	// Name is the rule, agent check or data source name; for
	// DiskFromDefault it is DiscoveryDiskName when discovery.disk sets a
	// threshold, else "" (the built-in values).
	Name string
	// File is the config file of the rule, agent check or data source
	// ("ui" for one made in the web UI); "" for DiskFromDefault.
	File string
}

// DiskPatchSets reports whether p sets at least one threshold.
func DiskPatchSets(p *config.DiskPatch) bool {
	return p != nil && (p.WarnPct != nil || p.CritPct != nil || p.InodeWarnPct != nil || p.InodeCritPct != nil)
}

// DefaultDiskOrigin is the DiskFromDefault origin under cfg (nil: no
// config, the built-in values).
func DefaultDiskOrigin(cfg *config.Config) DiskOrigin {
	o := DiskOrigin{Source: DiskFromDefault}
	if cfg != nil && DiskPatchSets(cfg.Discovery.Disk) {
		o.Name = DiscoveryDiskName
	}
	return o
}

// DiskThresholdOrigin is the origin of the thresholds of def, a disk check
// of out (an agent's computed Output), under cfg, the config the Output was
// computed with. It re-reads cfg the way Compute did and never re-decides
// the disk: the verdict comes from out.Why. A def that is not a disk check,
// or whose agent check or rule is no longer in cfg, is DefaultDiskOrigin.
func DiskThresholdOrigin(cfg *config.Config, out Output, def CheckDef) DiskOrigin {
	base := DefaultDiskOrigin(cfg)
	if cfg == nil || def.Kind != "disk" {
		return base
	}
	host := out.Tags["host"]
	switch def.Source {
	case "agent_check":
		for _, ac := range cfg.AgentChecks {
			if ac.Kind == "disk" && AgentCheckName(host, ac.Name) == def.Name && ac.File == def.File {
				if DiskPatchSets(ac.Disk) {
					return DiskOrigin{Source: DiskFromAgentCheck, Name: ac.Name, File: ac.File}
				}
				return base
			}
		}
	case "discovered":
		why, ok := out.Why[def.Kind+"|"+def.Identity]
		if !ok || (why.Reason != WhyRule && why.Reason != WhyDecision) {
			return base // default and kept verdicts take no rule's settings
		}
		// A rule verdict's rule is the first matching rule, a watch rule;
		// a decision takes the first matching watch rule's settings. Both
		// are ruleFor's answer.
		if r := ruleFor(cfg, def.Kind, def.Identity, host, out.Tags, "watch"); r != nil && DiskPatchSets(r.Disk) {
			return DiskOrigin{Source: DiskFromRule, Name: r.Name, File: r.File}
		}
	}
	return base
}
