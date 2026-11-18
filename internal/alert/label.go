package alert

import (
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
)

// LabelCritical is the label of the down level of a resource check.
const LabelCritical = "critical"

// LevelLabel is the lower-case name people see for status s of a check of
// checkType: LabelCritical for check.StatusDown when
// config.IsResourceType(checkType), else s.String() ("up", "warning", "down",
// "unknown"). It is the only place Go turns a status into a human label.
func LevelLabel(checkType string, s check.Status) string {
	if s == check.StatusDown && config.IsResourceType(checkType) {
		return LabelCritical
	}
	return s.String()
}
