package httpapi

import (
	"slices"
	"testing"
	"time"

	"github.com/trick77/radar/internal/level"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// TestNoFix_countsAndRowLevel: f1 (litellm, now, fixed in 1.99.0) has only a release candidate to go to, so it is
// counted and shown as nofix while its stored level stays now; a stable 1.99.0 makes f1 now again by itself.
func TestNoFix_countsAndRowLevel(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
		{Version: "1.99.0rc1", Prerelease: true}}, now)
	must(t, err)
	overview := func() Overview {
		t.Helper()
		var ov Overview
		fx.getJSON(t, "/api/v1/overview", &ov)
		return ov
	}
	findings := func(query string) []int64 {
		t.Helper()
		var got FindingList
		fx.getJSON(t, "/api/v1/findings?"+query, &got)
		return findingIDs(got.Findings)
	}

	ov := overview()
	if want := (Counts{Soon: 1, NoFix: 1, Watch: 1}); ov.Counts != want {
		t.Errorf("overview counts = %+v, want %+v", ov.Counts, want)
	}
	if r := ov.Products[0]; r.Level != "nofix" {
		t.Errorf("litellm row level = %q", r.Level)
	}
	// by urgency: nofix, being exploited, before soon before watch
	if got, want := findings(""), []int64{fx.f1.ID, fx.f3.ID, fx.f2.ID}; !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if got := findings("level=nofix"); !slices.Equal(got, []int64{fx.f1.ID}) {
		t.Errorf("findings?level=nofix = %v", got)
	}
	if r := fx.f1row(t); r.Level != store.LevelNow || r.Action != "nofix" {
		t.Errorf("f1 level %q action %q, want now and nofix", r.Level, r.Action)
	}

	_, err = fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.99.0"}}, now)
	must(t, err)
	if got := findings("level=now"); !slices.Equal(got, []int64{fx.f1.ID}) {
		t.Errorf("findings?level=now with a stable fix = %v", got)
	}
	if want := (Counts{Now: 1, Soon: 1, Watch: 1}); overview().Counts != want {
		t.Errorf("overview counts with a stable fix = %+v, want %+v", overview().Counts, want)
	}
}

// f1row is f1's row on the findings route.
func (fx *fixture) f1row(t *testing.T) FindingRow {
	t.Helper()
	var list FindingList
	fx.getJSON(t, "/api/v1/findings?product=litellm", &list)
	for _, r := range list.Findings {
		if r.ID == fx.f1.ID {
			return r
		}
	}
	t.Fatal("f1 not listed")
	return FindingRow{}
}

// TestNoFix_reason: f1 (litellm 1.98.4, now, fixed in 1.99.0) says why it has no stable fix.
func TestNoFix_reason(t *testing.T) {
	fx := newFixture(t)
	put := func(rs ...source.Release) {
		t.Helper()
		_, err := fx.st.PutReleases(ctx, "litellm", "litellm", rs, now)
		must(t, err)
	}
	put(source.Release{Version: "1.98.4"}, source.Release{Version: "1.99.1rc1", Prerelease: true})
	if got := fx.f1row(t).NoFixReason; got != "prerelease" {
		t.Errorf("reason with a pre-release above the fix = %q", got)
	}
	// A watch finding keeps its action and says so too.
	w := fx.f1
	w.Level = store.LevelWatch
	_, _, err := fx.st.SaveFinding(ctx, &w)
	must(t, err)
	if r := fx.f1row(t); r.Action != store.LevelWatch || r.NoFixReason != "prerelease" {
		t.Errorf("watch = %q %q", r.Action, r.NoFixReason)
	}
	// Fixed on an older line only; a newer stable release is no evidence of the fix.
	f := fx.f1
	f.FixedIn = "1.97.3"
	_, _, err = fx.st.SaveFinding(ctx, &f)
	must(t, err)
	put(source.Release{Version: "1.98.5"})
	if r := fx.f1row(t); r.Action != "nofix" || r.NoFixReason != "older-line" {
		t.Errorf("older-line = %q %q", r.Action, r.NoFixReason)
	}
}

// TestNoFix_shield: only an open, unmuted now finding without a stable fix is one to shield from, also beside a
// finding with an upgrade.
func TestNoFix_shield(t *testing.T) {
	fx := newFixture(t)
	shield := func() *NewestFinding {
		t.Helper()
		return fx.overviewRow(t, "litellm").Shield
	}
	put := func(rs ...source.Release) {
		t.Helper()
		_, err := fx.st.PutReleases(ctx, "litellm", "litellm", rs, now)
		must(t, err)
	}
	put(source.Release{Version: "1.98.4"}, source.Release{Version: "1.98.9"},
		source.Release{Version: "1.99.1rc1", Prerelease: true})
	got := shield()
	if got == nil || got.VulnID != fx.f1.VulnID || got.Level != "nofix" || got.NoFixReason != "prerelease" ||
		!slices.Equal(got.Triggers, []string{"kev", "critical"}) {
		t.Fatalf("shield = %+v, want %s without a stable fix", got, fx.f1.VulnID)
	}

	// An upgrade for another finding is what is due first; it does not hide the one without a fix.
	f2 := fx.f2
	f2.Level, f2.Verdict, f2.FixedIn = store.LevelNow, store.VerdictAffected, "1.98.9"
	_, _, err := fx.st.SaveFinding(ctx, &f2)
	must(t, err)
	row := fx.overviewRow(t, "litellm")
	if row.Due == nil || row.Due.VulnID != f2.VulnID || row.Due.Level != store.LevelNow {
		t.Errorf("due = %+v, want %s", row.Due, f2.VulnID)
	}
	if row.Shield == nil || row.Shield.VulnID != fx.f1.VulnID {
		t.Errorf("shield beside an upgrade = %+v, want %s", row.Shield, fx.f1.VulnID)
	}

	f1 := fx.f1
	f1.Level = store.LevelSoon
	_, _, err = fx.st.SaveFinding(ctx, &f1)
	must(t, err)
	if got := shield(); got != nil {
		t.Errorf("shield for a soon finding = %+v, want none", got)
	}
	f1.Level = store.LevelNow
	_, _, err = fx.st.SaveFinding(ctx, &f1)
	must(t, err)

	must(t, fx.st.SetMute(ctx, store.Mute{FindingID: f1.ID, MutedAt: now, Level: f1.Level}))
	if got := shield(); got != nil {
		t.Errorf("shield for a muted finding = %+v, want none", got)
	}
	_, err = fx.st.ClearMuteGroup(ctx, f1.ID)
	must(t, err)
	if shield() == nil {
		t.Error("no shield once unmuted")
	}
	put(source.Release{Version: "1.99.0"})
	if got := shield(); got != nil {
		t.Errorf("shield with a stable fix out = %+v, want none", got)
	}
}

// TestNoFix_shieldComponent: a finding to shield from names its package when the product is an own image, so the UI
// asks whether the image uses it instead of asking to take it offline; a watchlist product's component is not named,
// the operator listed it.
func TestNoFix_shieldComponent(t *testing.T) {
	fx := newFixture(t)
	lib := fx.f1
	lib.ID, lib.FixedIn, lib.Component = 0, "", "webp"
	_, _, err := fx.st.SaveFinding(ctx, &lib)
	must(t, err)
	if got := fx.overviewRow(t, "litellm").Shield; got == nil || got.Component != "" {
		t.Fatalf("shield of a watchlist product = %+v, want one without a component", got)
	}
	_, err = fx.st.UpsertImageProduct(ctx, store.ImageProduct{ID: "own-rongo", Name: "rongo",
		Image: "ghcr.io/trick77/rongo"}, now)
	must(t, err)
	own := lib
	own.ID, own.ProductID, own.Component, own.Running, own.Version = 0, "own-rongo", "deb:openssh", "0.3.3", "1:10.0p1-7"
	_, _, err = fx.st.SaveFinding(ctx, &own)
	must(t, err)
	if got := fx.overviewRow(t, "own-rongo").Shield; got == nil || got.VulnID != own.VulnID ||
		got.Component != "deb:openssh" {
		t.Errorf("shield of an own image = %+v, want %s in deb:openssh", got, own.VulnID)
	}
}

// TestNoFix_shieldWithoutFixedVersion: a now finding nobody knows a fixed version for is one to shield from, also
// where patchability cannot be told; it is not due beside that, so what can be installed shows.
func TestNoFix_shieldWithoutFixedVersion(t *testing.T) {
	fx := newFixture(t)
	save := func(f store.Finding) {
		t.Helper()
		_, _, err := fx.st.SaveFinding(ctx, &f)
		must(t, err)
	}
	check := func(id, shield, due string) {
		t.Helper()
		row := fx.overviewRow(t, id)
		if row.Shield == nil || row.Shield.VulnID != shield {
			t.Errorf("%s shield = %+v, want %s", id, row.Shield, shield)
		}
		if got := row.Due; due == "" && got != nil || due != "" && (got == nil || got.VulnID != due) {
			t.Errorf("%s due = %+v, want %q", id, got, due)
		}
	}

	// No release of litellm is stored.
	f1 := fx.f1
	f1.FixedIn = ""
	save(f1)
	check("litellm", fx.f1.VulnID, fx.f2.VulnID)
	if got := fx.overviewRow(t, "litellm").Shield.Verdict; got != store.VerdictAffected {
		t.Errorf("verdict = %q", got)
	}
	// Nobody verified that it affects the running version: no ground to take it offline, it waits for a fix and says
	// so, also beside a newer one that is not exploited.
	f1.Verdict = store.VerdictUnknown
	save(f1)
	plain := f1
	plain.ID, plain.VulnID, plain.Verdict = 0, fx.f3.VulnID, store.VerdictAffected
	plain.Triggers, plain.FirstSeen = []string{level.TriggerCritical}, f1.FirstSeen.Add(time.Hour)
	save(plain)
	if row := fx.overviewRow(t, "litellm"); row.Shield != nil || row.Level != "nofix" || row.Due == nil ||
		row.Due.VulnID != f1.VulnID || row.Due.Level != "nofix" || row.Due.Verdict != store.VerdictUnknown {
		t.Errorf("unverified: level %s shield %+v due %+v", row.Level, row.Shield, row.Due)
	}

	// spring-framework is a library of boot, whose releases are stored.
	f3 := fx.f3
	f3.Level, f3.FixedIn, f3.CleanIn, f3.FixKnown = store.LevelNow, "", "", nil
	f3.Triggers = []string{level.TriggerKEV}
	save(f3)
	check("boot", fx.f3.VulnID, "")
	other := fx.f3
	other.ID, other.VulnID = 0, fx.f1.VulnID
	save(other)
	check("boot", fx.f3.VulnID, fx.f1.VulnID)
	if row := fx.overviewRow(t, "boot"); row.Due.Level != store.LevelSoon || row.Running[0].Upgrade == nil {
		t.Errorf("due = %+v, upgrade = %+v, want the soon upgrade", row.Due, row.Running[0].Upgrade)
	}
}

// TestNoFix_shieldNeedsEvidence: without a fix only what is exploited or has a public exploit takes a product offline;
// any other now finding waits for its fix, whether the product's own or a library's (boot, whose patchability cannot
// be told), and hides no upgrade.
func TestNoFix_shieldNeedsEvidence(t *testing.T) {
	for _, tt := range []struct {
		triggers []string
		shield   bool
	}{
		{[]string{level.TriggerCritical}, false},
		{[]string{level.TriggerEPSS}, false},
		{[]string{level.TriggerCritical, level.TriggerEPSS}, false},
		{[]string{level.TriggerKEV}, true},
		{[]string{level.TriggerExploit}, true},
		{[]string{level.TriggerCompromised}, true},
		{[]string{level.TriggerKEV, level.TriggerCritical}, true},
	} {
		fx := newFixture(t)
		_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
			{Version: "1.99.1rc1", Prerelease: true}}, now)
		must(t, err)
		for _, f := range []store.Finding{fx.f1, fx.f3} {
			f.Level, f.Triggers = store.LevelNow, tt.triggers
			if f.ProductID == "boot" {
				f.FixedIn, f.CleanIn, f.FixKnown = "", "", nil
			}
			_, _, err := fx.st.SaveFinding(ctx, &f)
			must(t, err)
			row := fx.overviewRow(t, f.ProductID)
			if tt.shield {
				if row.Shield == nil || row.Shield.VulnID != f.VulnID ||
					!slices.Equal(row.Shield.Triggers, tt.triggers) || row.Due != nil && row.Due.VulnID == f.VulnID {
					t.Errorf("%s %v: shield = %+v, due = %+v", f.ProductID, tt.triggers, row.Shield, row.Due)
				}
				continue
			}
			if row.Shield != nil || row.Due == nil || row.Due.VulnID != f.VulnID || row.Due.Level != "nofix" {
				t.Errorf("%s %v: shield = %+v, due = %+v, want it to wait", f.ProductID, tt.triggers, row.Shield,
					row.Due)
			}
		}
		if tt.shield {
			continue
		}
		other := fx.f3
		other.ID, other.VulnID = 0, fx.f1.VulnID
		_, _, err = fx.st.SaveFinding(ctx, &other)
		must(t, err)
		if row := fx.overviewRow(t, "boot"); row.Due == nil || row.Due.VulnID != other.VulnID ||
			row.Due.Level != store.LevelSoon {
			t.Errorf("%v: due = %+v, want the soon upgrade", tt.triggers, row.Due)
		}
	}
}

// TestNoFix_unknownFixEverywhere: findings of a library nobody knows a fixed version for, one critical and one high,
// have nothing to install at either level, and every answer says so.
func TestNoFix_unknownFixEverywhere(t *testing.T) {
	fx := newFixture(t)
	high := fx.f3
	high.FixedIn, high.CleanIn, high.FixKnown = "", "", nil
	critical := high
	critical.ID, critical.VulnID, critical.Level = 0, fx.f1.VulnID, store.LevelNow
	critical.Triggers, critical.FirstSeen = []string{level.TriggerCritical}, high.FirstSeen.Add(-time.Hour)
	for _, f := range []*store.Finding{&high, &critical} {
		_, _, err := fx.st.SaveFinding(ctx, f)
		must(t, err)
	}
	want := Counts{NoFix: 2}

	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	if c := (Counts{Now: 1, NoFix: 2, Watch: 1}); ov.Counts != c {
		t.Errorf("overview counts = %+v, want %+v", ov.Counts, c)
	}
	for _, e := range ov.Exposure["boot"] {
		if e.Action != "nofix" {
			t.Errorf("exposure = %+v", e)
		}
	}
	var pd ProductDetail
	fx.getJSON(t, "/api/v1/products/boot", &pd)
	for where, row := range map[string]ProductRow{"overview": fx.overviewRow(t, "boot"), "product": pd.Product} {
		if row.Level != "nofix" || row.Counts != want || row.Newest.Level != "nofix" || row.Due == nil ||
			row.Due.Level != "nofix" || row.Due.NoFixReason != "unknown" || row.Shield != nil ||
			row.Running[0].Upgrade != nil {
			t.Errorf("%s: level %s counts %+v newest %+v due %+v shield %+v", where, row.Level, row.Counts,
				row.Newest, row.Due, row.Shield)
		}
	}
	for _, c := range pd.Components {
		if c.Name == high.Component && c.Counts != want {
			t.Errorf("component counts = %+v", c.Counts)
		}
	}
	for lvl, n := range map[string]int{"now": 0, "soon": 0, "nofix": 2} {
		var list FindingList
		fx.getJSON(t, "/api/v1/findings?product=boot&level="+lvl, &list)
		if len(list.Findings) != n {
			t.Errorf("findings?level=%s = %+v, want %d", lvl, list.Findings, n)
		}
		for _, f := range list.Findings {
			if f.Action != "nofix" || f.NoFixReason != "unknown" {
				t.Errorf("finding = action %q reason %q", f.Action, f.NoFixReason)
			}
		}
	}
	var d VulnDetail
	fx.getJSON(t, "/api/v1/vulns/"+high.VulnID, &d)
	if d.Level != "nofix" {
		t.Errorf("vuln level = %q", d.Level)
	}
	var products mcpProductList
	structured(t, fx.call(t, "list_products", map[string]any{}), &products)
	i := slices.IndexFunc(products.Products, func(p mcpProduct) bool { return p.ID == "boot" })
	if p := products.Products[i]; p.Level != "nofix" || p.Open != want {
		t.Errorf("list_products = %+v", p)
	}

	// Exploited, the product is one to shield; its action stays nofix.
	critical.Triggers = []string{level.TriggerKEV, level.TriggerCritical}
	_, _, err := fx.st.SaveFinding(ctx, &critical)
	must(t, err)
	if row := fx.overviewRow(t, "boot"); row.Shield == nil || row.Shield.VulnID != critical.VulnID ||
		row.Shield.Level != "nofix" || row.Level != "nofix" || row.Due == nil || row.Due.VulnID != high.VulnID {
		t.Errorf("exploited: level %s shield %+v due %+v", row.Level, row.Shield, row.Due)
	}
}

// TestNoFix_exploitedLeads: without a fix, what is exploited goes before a soon upgrade and what is not after it, in
// the product's row, its findings and over MCP.
func TestNoFix_exploitedLeads(t *testing.T) {
	fx := newFixture(t)
	stuck := fx.f3
	stuck.ID, stuck.VulnID, stuck.Level = 0, fx.f1.VulnID, store.LevelNow
	stuck.FixedIn, stuck.CleanIn, stuck.FixKnown = "", "", nil
	stuck.FirstSeen = fx.f3.FirstSeen.Add(-time.Hour)
	for _, tt := range []struct {
		trigger, level string
		leads          bool
	}{
		{level.TriggerCritical, store.LevelSoon, false},
		{level.TriggerKEV, "nofix", true},
	} {
		stuck.Triggers = []string{tt.trigger}
		_, _, err := fx.st.SaveFinding(ctx, &stuck)
		must(t, err)
		order := []string{fx.f3.VulnID, stuck.VulnID}
		if tt.leads {
			slices.Reverse(order)
		}

		row := fx.overviewRow(t, "boot")
		if row.Level != tt.level || row.Newest.VulnID != order[0] || row.Newest.Level != tt.level ||
			row.Due == nil || row.Due.VulnID != fx.f3.VulnID || row.Running[0].Upgrade == nil {
			t.Errorf("%s: level %s newest %+v due %+v", tt.trigger, row.Level, row.Newest, row.Due)
		}
		var ov Overview
		fx.getJSON(t, "/api/v1/overview", &ov)
		var list FindingList
		fx.getJSON(t, "/api/v1/findings?product=boot", &list)
		var pd ProductDetail
		fx.getJSON(t, "/api/v1/products/boot", &pd)
		var mcp struct {
			Findings []mcpFinding `json:"findings"`
		}
		structured(t, fx.call(t, "list_findings", map[string]any{"product": "boot"}), &mcp)
		got := map[string][]string{}
		for _, e := range ov.Exposure["boot"] {
			got["exposure"] = append(got["exposure"], e.VulnID)
		}
		for _, f := range list.Findings {
			got["findings"] = append(got["findings"], f.VulnID)
		}
		for _, f := range pd.Findings {
			got["product page"] = append(got["product page"], f.VulnID)
		}
		for _, f := range mcp.Findings {
			got["list_findings"] = append(got["list_findings"], f.VulnID)
		}
		for _, where := range []string{"exposure", "findings", "product page", "list_findings"} {
			if !slices.Equal(got[where], order) {
				t.Errorf("%s: %s = %v, want %v", tt.trigger, where, got[where], order)
			}
		}
		var products mcpProductList
		structured(t, fx.call(t, "list_products", map[string]any{}), &products)
		i := slices.IndexFunc(products.Products, func(p mcpProduct) bool { return p.ID == "boot" })
		if p := products.Products[i]; p.Level != tt.level || p.Open != (Counts{Soon: 1, NoFix: 1}) {
			t.Errorf("%s: list_products = %+v", tt.trigger, p)
		}
	}
	// One vuln, exploited without a fix in one product and to patch soon in another.
	soon := fx.f1
	soon.Level, soon.Triggers = store.LevelSoon, []string{level.TriggerHigh}
	_, _, err := fx.st.SaveFinding(ctx, &soon)
	must(t, err)
	var d VulnDetail
	fx.getJSON(t, "/api/v1/vulns/"+stuck.VulnID, &d)
	if d.Level != "nofix" || !slices.Equal(d.Triggers, []string{level.TriggerKEV}) {
		t.Errorf("vuln = %s %v", d.Level, d.Triggers)
	}
}

// TestNoFix_libraryPrerelease: a fixed version of a library that is a pre-release or on an older line is nothing to
// install: the product stays one to shield, without an upgrade, until a real one is out.
func TestNoFix_libraryPrerelease(t *testing.T) {
	fx := newFixture(t)
	f := fx.f3
	f.Level, f.Triggers, f.CleanIn, f.FixKnown = store.LevelNow, []string{level.TriggerKEV}, "", nil
	for _, tt := range []struct{ fixedIn, reason string }{
		{"", "unknown"}, {"99.0.0-RC1", "prerelease"}, {"0.0.1", "older-line"}, {"", "unknown"}, {"99.0.0", ""},
	} {
		f.FixedIn = tt.fixedIn
		_, _, err := fx.st.SaveFinding(ctx, &f)
		must(t, err)
		row := fx.overviewRow(t, "boot")
		if tt.reason == "" {
			if row.Shield != nil || row.Level != store.LevelNow || row.Running[0].Upgrade == nil {
				t.Errorf("fixed in %s: level %s shield %+v", tt.fixedIn, row.Level, row.Shield)
			}
			continue
		}
		if row.Level != "nofix" || row.Shield == nil || row.Shield.NoFixReason != tt.reason ||
			row.Running[0].Upgrade != nil {
			t.Errorf("fixed in %q: level %s shield %+v upgrade %+v", tt.fixedIn, row.Level, row.Shield,
				row.Running[0].Upgrade)
		}
	}
}

// TestNoFix_noImage: f1 whose fix release has no image yet is nofix for reason noimage and names that release; once
// the image is out it is now again.
func TestNoFix_noImage(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
		{Version: "1.99.2", NoImage: true}, {Version: "1.99.1", NoImage: true}}, now)
	must(t, err)
	if r := fx.f1row(t); r.Action != "nofix" || r.NoFixReason != "noimage" || r.NoFixRelease != "1.99.1" {
		t.Errorf("f1 = action %q reason %q release %q; want nofix noimage 1.99.1", r.Action, r.NoFixReason,
			r.NoFixRelease)
	}
	_, err = fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.99.1"}}, now)
	must(t, err)
	// FixedIn is 1.99.0, which never shipped: the release to install is 1.99.1.
	if r := fx.f1row(t); r.Action != store.LevelNow || r.FixRelease != "1.99.1" {
		t.Errorf("f1 with the image out = action %q release %q", r.Action, r.FixRelease)
	}
}
