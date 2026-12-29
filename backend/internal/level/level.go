// Package level turns what is known about a vulnerability into an action level: act now, soon, or watch.
package level

import (
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// EPSSNow is the EPSS probability from which a vulnerability is acted on at once.
const EPSSNow = 0.5

// Triggers, in the order Decide lists them.
const (
	TriggerCompromised = "compromised"
	TriggerKEV         = "kev"
	TriggerExploit     = "exploit"
	TriggerCritical    = "critical"
	TriggerEPSS        = "epss"
	TriggerHigh        = "high"
)

// Exploited reports whether trigger is evidence that the vulnerability is or can be exploited today; a severity or an
// EPSS forecast is none.
func Exploited(trigger string) bool {
	return trigger == TriggerCompromised || trigger == TriggerKEV || trigger == TriggerExploit
}

// Input is what is known about one vulnerability.
type Input struct {
	Severity      source.Severity // highest over all sources, Red Hat included
	KEV           bool
	EPSS          float64 // 0 when unknown
	ExploitPublic bool
	Compromised   bool // the release itself is malicious (reserved; false for now)
}

// Decide returns the action level and the triggers behind it, strongest first.
// now  ← any of: Severity critical ("critical"), KEV ("kev"), EPSS >= 0.5 ("epss"), ExploitPublic ("exploit"),
// Compromised ("compromised");
// soon ← Severity high ("high");
// watch otherwise (no trigger).
func Decide(in Input) (level string, triggers []string) {
	if in.Compromised {
		triggers = append(triggers, TriggerCompromised)
	}
	if in.KEV {
		triggers = append(triggers, TriggerKEV)
	}
	if in.ExploitPublic {
		triggers = append(triggers, TriggerExploit)
	}
	if in.Severity >= source.SeverityCritical {
		triggers = append(triggers, TriggerCritical)
	}
	if in.EPSS >= EPSSNow {
		triggers = append(triggers, TriggerEPSS)
	}
	if len(triggers) > 0 {
		return store.LevelNow, triggers
	}
	if in.Severity == source.SeverityHigh {
		return store.LevelSoon, []string{TriggerHigh}
	}
	return store.LevelWatch, nil
}
