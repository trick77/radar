package poll

import (
	"slices"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

func TestJudgeComponent(t *testing.T) {
	adv := func(src string, rs ...vercmp.Range) source.Advisory {
		return source.Advisory{Source: src, ID: src, Affected: []source.Affected{{Package: litellmPkg, Ranges: rs}}}
	}
	idx := recordIndex{litellmPkg: {
		{vulnID: "V1", adv: adv("a", vercmp.Range{Introduced: "1.0", Fixed: "1.5"})},
		{vulnID: "V1", adv: adv("b", vercmp.Range{Introduced: "1.0", Fixed: "1.3"})},
		{vulnID: "V1", adv: adv("c")}, // no ranges: unknown, loses to affected
		{vulnID: "V2", adv: adv("d")},
		{vulnID: "V3", adv: adv("e", vercmp.Range{Introduced: "2.0"})},
		{vulnID: "V4", adv: adv("f")},
		{vulnID: "V4", adv: adv("g", vercmp.Range{Introduced: "1.0"})},
	}}
	got := judgeComponent(idx, []source.PackageRef{litellmPkg}, "1.2")
	want := map[string]verdict{
		"V1": {v: source.AffectedYes, fixed: "1.3"},
		"V2": {v: source.AffectedUnknown},
		"V4": {v: source.AffectedYes},
	}
	if len(got) != len(want) {
		t.Fatalf("verdicts = %+v", got)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s = %+v, want %+v", id, got[id], w)
		}
	}
}

func TestLower(t *testing.T) {
	if !lower(vercmp.PEP440, "1.2", "1.10") || lower(vercmp.PEP440, "x", "1.0") {
		t.Error("lower")
	}
}

// A withdrawn record does not count; an unknown verdict becomes an unknown finding.
func TestWithdrawnAndUnknown(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	gone := pypiAdvisory("osv", "CVE-2026-9", nil, source.SeverityHigh, vercmp.Range{Introduced: "1.0"})
	gone.Withdrawn = true
	unknown := source.Advisory{Source: "osv", ID: "CVE-2026-8", Severity: source.SeverityLow,
		Affected: []source.Affected{{Package: litellmPkg}}}
	e.src.add("litellm", SrcOSV, gone, unknown)
	e.run(t, e.p.PassFast)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.VulnID != "CVE-2026-8" || f.Verdict != store.VerdictUnknown || f.FixedIn != "" {
		t.Errorf("finding = %+v", f)
	}
}

// A plugin is judged at its newest stored release and skipped until one is stored.
func TestWordPressPlugin(t *testing.T) {
	wp := watch.Product{ID: "wp", Name: "WordPress", Kind: watch.KindWordPress, Running: []string{"7.1.5"},
		Plugins: []string{"elementor"}}
	e := newEnv(t, wp)
	plugin := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "elementor"}
	e.src.add("wp", SrcWPVuln, source.Advisory{Source: "wpvuln", ID: "CVE-2026-7", Severity: source.SeverityMedium,
		Affected: []source.Affected{{Package: plugin, Ranges: []vercmp.Range{{Fixed: "3.30.0"}}}}})
	e.scan(t)
	if fs := e.findings(t, store.FindingQuery{}); len(fs) != 0 {
		t.Fatalf("findings without a plugin release = %+v", fs)
	}

	e.src.releases["wp/elementor"] = []source.Release{{Version: "3.29.1"}, {Version: "3.29.0"},
		{Version: "3.31.0-beta1", Prerelease: true}, {Version: "3.29.9", Yanked: true}}
	e.run(t, e.p.PassFast)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.Component != "elementor" || f.Version != "3.29.1" || f.Running != "7.1.5" || f.FixedIn != "3.30.0" {
		t.Fatalf("finding = %+v", f)
	}

	e.src.releases["wp/elementor"] = append(e.src.releases["wp/elementor"], source.Release{Version: "3.30.0"})
	e.run(t, e.p.PassFast)
	if fs := e.findings(t, store.FindingQuery{}); len(fs) != 0 {
		t.Fatalf("findings after the plugin update = %+v", fs)
	}
	if rel := e.activity(t, "release"); len(rel) != 1 || rel[0].Text != "elementor 3.30.0 released" {
		t.Errorf("release activity = %+v", rel)
	}
}

// A managed Boot component the BOM gave no version for is not judged.
func TestManagedWithoutVersion(t *testing.T) {
	e := newEnv(t, bootProduct)
	e.src.boot["3.4.0"] = map[string]string{"spring-boot": "3.4.0"}
	e.src.add("spring", SrcOSV, source.Advisory{Source: "osv", ID: "CVE-2025-1", Severity: source.SeverityHigh,
		Affected: []source.Affected{{Package: tomcatPkg, Ranges: []vercmp.Range{{Fixed: "10.1.35"}}}}})
	e.run(t, e.p.PassFast)
	if fs := e.findings(t, store.FindingQuery{}); len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
}

// An OpenJDK range only says "last affected": the fix is the next stored release of the running line.
func TestFixTargetFromLastAffected(t *testing.T) {
	e := newEnv(t, javaProduct)
	e.src.add("java", SrcOpenJDK, openjdkAdvisory("CVE-2026-114938", 8.1, "25.0.5.0.3"))
	e.scan(t)
	if f := one(t, e.findings(t, store.FindingQuery{})); f.FixedIn != "" {
		t.Fatalf("fixed without releases = %q", f.FixedIn)
	}
	e.src.releases["java/java"] = []source.Release{{Version: "25.0.4"}, {Version: "25.0.5"}, {Version: "25.0.5.1"},
		{Version: "25.0.6"}, {Version: "26-ea", Prerelease: true}}
	e.run(t, e.p.PassFast)
	if f := one(t, e.findings(t, store.FindingQuery{})); f.FixedIn != "25.0.5.1" || f.Verdict != store.VerdictAffected {
		t.Errorf("finding = %+v", f)
	}
}

func TestFixTarget(t *testing.T) {
	rels := []store.Release{{Version: "25.0.6"}, {Version: "25.0.5.2", Yanked: true}, {Version: "25.0.5.1-ea", Prerelease: true},
		{Version: "26.0.1"}, {Version: "25.0.5"}, {Version: "x"}}
	if got := fixTarget(vercmp.JDK, rels, "25.0.5.0.3", "25.0.5"); got != "25.0.6" {
		t.Errorf("fixTarget = %q", got)
	}
	if got := fixTarget(vercmp.JDK, rels, "25.0.6", "25.0.5"); got != "" {
		t.Errorf("fixTarget beyond the line = %q", got)
	}
	if got := fixTarget(vercmp.JDK, rels, "25.0.5.0.3", "bad"); got != "" {
		t.Errorf("fixTarget of a bad version = %q", got)
	}
	noImage := append(slices.Clone(rels), store.Release{Version: "25.0.5.1", NoImage: true})
	if got := fixTarget(vercmp.JDK, noImage, "25.0.5.0.3", "25.0.5"); got != "25.0.6" {
		t.Errorf("fixTarget with a release without image = %q, want 25.0.6", got)
	}
	adv := source.Advisory{Affected: []source.Affected{
		{Package: jdkPkg, Ranges: []vercmp.Range{{Introduced: "25", LastAffected: "25.0.5.0.3"},
			{Introduced: "25", LastAffected: "25.0.7"}, {Introduced: "25", Fixed: "25.0.9", LastAffected: "25.0.8"},
			{Introduced: "26", LastAffected: "26.0.2"}}},
		{Package: litellmPkg, Ranges: []vercmp.Range{{LastAffected: "99"}}},
	}}
	if got := lastAffected(adv, jdkPkg, vercmp.JDK, "25.0.5"); got != "25.0.7" {
		t.Errorf("lastAffected = %q", got)
	}
}
