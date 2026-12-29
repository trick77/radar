package level

import (
	"slices"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

func TestExploited(t *testing.T) {
	_, all := Decide(Input{Severity: source.SeverityCritical, KEV: true, EPSS: 0.9, ExploitPublic: true,
		Compromised: true})
	got := slices.DeleteFunc(append(all, TriggerHigh, ""), func(s string) bool { return !Exploited(s) })
	if want := []string{"compromised", "kev", "exploit"}; !slices.Equal(got, want) {
		t.Errorf("evidence = %v, want %v", got, want)
	}
}

func TestDecide(t *testing.T) {
	tests := []struct {
		name  string
		in    Input
		level string
		trig  []string
	}{
		{"nothing", Input{}, store.LevelWatch, nil},
		{"medium", Input{Severity: source.SeverityMedium, EPSS: 0.49}, store.LevelWatch, nil},
		{"high", Input{Severity: source.SeverityHigh}, store.LevelSoon, []string{"high"}},
		{"critical", Input{Severity: source.SeverityCritical}, store.LevelNow, []string{"critical"}},
		{"kev", Input{KEV: true, Severity: source.SeverityLow}, store.LevelNow, []string{"kev"}},
		{"epss", Input{EPSS: 0.5}, store.LevelNow, []string{"epss"}},
		{"exploit", Input{ExploitPublic: true}, store.LevelNow, []string{"exploit"}},
		{"compromised", Input{Compromised: true}, store.LevelNow, []string{"compromised"}},
		{"high is dropped under now", Input{Severity: source.SeverityHigh, EPSS: 0.725}, store.LevelNow, []string{"epss"}},
		{"all", Input{Severity: source.SeverityCritical, KEV: true, EPSS: 0.9, ExploitPublic: true, Compromised: true},
			store.LevelNow, []string{"compromised", "kev", "exploit", "critical", "epss"}},
	}
	for _, tt := range tests {
		level, trig := Decide(tt.in)
		if level != tt.level || !slices.Equal(trig, tt.trig) {
			t.Errorf("%s: Decide = %s %v, want %s %v", tt.name, level, trig, tt.level, tt.trig)
		}
	}
}
