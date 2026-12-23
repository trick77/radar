package httpapi

import (
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

func TestUpgrade(t *testing.T) {
	rels := []store.Release{{Version: "8.3.30"}, {Version: "8.3.36"}, {Version: "8.3.37"}, {Version: "8.4.0"},
		{Version: "8.5.0"}, {Version: "8.6.0-rc1", Prerelease: true}}
	f := func(vuln, component, fixed, level string) store.Finding {
		return store.Finding{VulnID: vuln, Component: component, Running: "8.3.30", Version: "8.3.30", FixedIn: fixed,
			Level: level}
	}
	two := 2
	dirty := f("A", "php", "8.3.36", store.LevelNow)
	dirty.FixKnown, dirty.CleanIn = &two, "8.4.0"
	other := f("B", "php", "8.5.0", store.LevelNow)
	other.Running = "8.4.0"
	resolved := f("B", "php", "8.5.0", store.LevelNow)
	resolved.ResolvedAt = &now
	for _, tt := range []struct {
		name string
		fs   []store.Finding
		want *RunningUpgrade
	}{
		{"nothing open", nil, nil},
		{"the highest release needed", []store.Finding{f("A", "php", "8.3.36", store.LevelNow),
			f("B", "php", "8.3.37", store.LevelSoon)}, &RunningUpgrade{Version: "8.3.37", Closes: 2, Open: 2}},
		{"a watch finding does not push it further", []store.Finding{f("A", "php", "8.3.36", store.LevelNow),
			f("B", "php", "8.5.0", store.LevelWatch)}, &RunningUpgrade{Version: "8.3.36", Closes: 1, Open: 2}},
		{"watch findings alone", []store.Finding{f("B", "php", "8.5.0", store.LevelWatch)},
			&RunningUpgrade{Version: "8.5.0", Level: store.LevelWatch, Closes: 1, Open: 1}},
		{"the clean release over one with known vulns", []store.Finding{dirty},
			&RunningUpgrade{Version: "8.4.0", Closes: 1, Open: 1}},
		{"the release still lists the vuln", []store.Finding{f("LISTED", "php", "8.3.36", store.LevelNow),
			f("B", "php", "8.5.0", store.LevelNow)}, &RunningUpgrade{Version: "8.5.0", Closes: 1, Open: 2}},
		{"only a prerelease", []store.Finding{f("A", "php", "8.6.0", store.LevelNow)}, nil},
		{"other versions and resolved findings do not count", []store.Finding{other, resolved,
			f("A", "php", "8.3.36", store.LevelNow)}, &RunningUpgrade{Version: "8.3.36", Closes: 1, Open: 1}},
		// A library's fixed version is no product release.
		{"libraries are named, not versioned", []store.Finding{f("A", "zlib", "1.3", store.LevelNow),
			f("B", "openssl", "3.1", store.LevelNow), f("C", "zlib", "1.4", store.LevelNow),
			f("D", "curl", "", store.LevelNow)}, &RunningUpgrade{Open: 4, Components: []string{"openssl", "zlib"}}},
		{"a watch finding names no release while a library is urgent", []store.Finding{
			f("A", "zlib", "1.3", store.LevelSoon), f("B", "php", "8.3.36", store.LevelWatch),
			f("C", "curl", "8.1", store.LevelWatch)},
			&RunningUpgrade{Level: store.LevelSoon, Open: 3, Components: []string{"zlib"}}},
		{"a library more urgent than the product's own", []store.Finding{f("A", "zlib", "1.3", store.LevelNow),
			f("B", "php", "8.3.36", store.LevelSoon)}, &RunningUpgrade{Version: "8.3.36", Closes: 1, Open: 2,
			Components: []string{"zlib"}, ComponentsFirst: true}},
		{"watch findings of the product and a library", []store.Finding{f("A", "zlib", "1.3", store.LevelWatch),
			f("B", "php", "8.3.36", store.LevelWatch)}, &RunningUpgrade{Version: "8.3.36", Level: store.LevelWatch,
			Closes: 1, Open: 2, Components: []string{"zlib"}}},
		// 8.4.0 was never checked: that A's fix on 8.3 is in it too is a guess.
		{"an unchecked newer line closes only its own", []store.Finding{f("A", "php", "8.3.36", store.LevelNow),
			f("B", "php", "8.4.0", store.LevelNow)}, &RunningUpgrade{Version: "8.4.0", Closes: 1, Open: 2}},
		{"a checked one closes both", []store.Finding{f("A", "php", "8.3.36", store.LevelNow),
			f("B", "php", "8.5.0", store.LevelNow)}, &RunningUpgrade{Version: "8.5.0", Closes: 2, Open: 2}},
		{"no releases: the advisory's version", []store.Finding{f("A", "norels", "8.3.36", store.LevelNow)},
			&RunningUpgrade{Version: "8.3.36", Closes: 1, Open: 1}},
		{"no releases: never an older line", []store.Finding{f("A", "norels", "8.2.9", store.LevelNow)}, nil},
		{"no releases: never a prerelease", []store.Finding{f("A", "norels", "8.4.0-rc1", store.LevelNow)}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			self, known := "php", rels
			if len(tt.fs) > 0 && tt.fs[0].Component == "norels" {
				self, known = "norels", nil
			}
			pf := &productFacts{scheme: vercmp.Dotted, self: self, fix: patch.New(vercmp.Dotted, self, known),
				checks: map[string]store.ReleaseCheck{"8.5.0": {Affected: []string{"LISTED"}, Complete: true}}}
			if tt.want != nil && tt.want.Level == "" {
				tt.want.Level = store.LevelNow
			}
			if tt.want != nil && tt.want.Version == "" {
				tt.want.ComponentsFirst = true
			}
			if tt.want != nil && tt.want.Version == "8.5.0" {
				tt.want.Check = &TargetCheck{Affected: 1, Complete: true}
			}
			got, err := (&reader{}).upgrade(store.Product{ID: "php"}, pf, "8.3.30", tt.fs)
			must(t, err)
			if tt.want != nil && tt.want.Components == nil {
				tt.want.Components = []string{}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("upgrade = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestExposure(t *testing.T) {
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	at := func(days int) *time.Time { d := ago(days); return &d }
	r := &reader{now: now, byID: map[string]store.Product{"img": {ID: "img", Kind: store.KindImage}}, facts: map[string]*productFacts{
		"img": {fix: patch.Product{Bundled: true}}}}
	got, err := r.exposure([]store.Finding{
		{ID: 1, VulnID: "WATCH", ProductID: "img", Level: store.LevelWatch, FirstSeen: ago(90)},
		// NOW stayed open over two version changes: one bar from the first day.
		{ID: 2, VulnID: "NOW", ProductID: "img", Level: store.LevelNow, FirstSeen: ago(60), ResolvedAt: at(40), SuccessorID: 3},
		{ID: 3, VulnID: "NOW", ProductID: "img", Level: store.LevelNow, FirstSeen: ago(40), ResolvedAt: at(20), SuccessorID: 4},
		{ID: 4, VulnID: "NOW", ProductID: "img", FixedIn: "2", Level: store.LevelNow, FirstSeen: ago(20)},
		{ID: 5, VulnID: "CLOSED", ProductID: "img", FixedIn: "2", Level: store.LevelNow, FirstSeen: ago(50), ResolvedAt: at(10)},
		{ID: 6, VulnID: "LONG-CLOSED", ProductID: "img", Level: store.LevelNow, FirstSeen: ago(400), ResolvedAt: at(200)},
		{ID: 7, VulnID: "NOFIX", ProductID: "img", Level: store.LevelNow, FirstSeen: ago(5)},
		// Rolled back: 9 is open again and still names the successor 10, which was handed back to it.
		{ID: 9, VulnID: "BACK", ProductID: "img", FixedIn: "2", Level: store.LevelSoon, FirstSeen: ago(30), SuccessorID: 10},
		{ID: 10, VulnID: "BACK", ProductID: "img", FixedIn: "2", Level: store.LevelSoon, FirstSeen: ago(8), ResolvedAt: at(2),
			SuccessorID: 9},
		// The same, fixed since: one closed bar.
		{ID: 11, VulnID: "BACK-CLOSED", ProductID: "img", FixedIn: "2", Level: store.LevelSoon, FirstSeen: ago(35),
			ResolvedAt: at(12), SuccessorID: 12},
		{ID: 12, VulnID: "BACK-CLOSED", ProductID: "img", FixedIn: "2", Level: store.LevelSoon, FirstSeen: ago(20),
			ResolvedAt: at(15), SuccessorID: 11},
		{ID: 8, VulnID: "GONE", ProductID: "no-such-product", Level: store.LevelNow, FirstSeen: ago(5)},
	})
	must(t, err)
	want := map[string][]ExposureRow{"img": {
		{VulnID: "NOW", Action: "now", From: ts(ago(60))},
		{VulnID: "BACK", Action: "soon", From: ts(ago(30))},
		{VulnID: "NOFIX", Action: "nofix", From: ts(ago(5))},
		{VulnID: "WATCH", Action: "watch", From: ts(ago(90))},
		{VulnID: "CLOSED", Action: "now", From: ts(ago(50)), To: tsPtr(at(10))},
		{VulnID: "BACK-CLOSED", Action: "soon", From: ts(ago(35)), To: tsPtr(at(12))},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exposure = %+v, want %+v", got, want)
	}
}
