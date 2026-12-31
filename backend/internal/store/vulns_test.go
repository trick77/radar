package store

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

var t0 = time.Unix(1_700_000_000, 0).UTC()

// addProduct inserts a bare product row.
func addProduct(t *testing.T, s *Store, id string) {
	t.Helper()
	if _, err := s.DB().ExecContext(t.Context(), `INSERT INTO product (id, name, kind, position, first_seen)
		VALUES (?, ?, 'php', 0, 0)`, id, id); err != nil {
		t.Fatal(err)
	}
}

func upsert(t *testing.T, s *Store, a source.Advisory, now time.Time) (string, bool) {
	t.Helper()
	id, changed, err := s.UpsertAdvisory(t.Context(), a, now)
	if err != nil {
		t.Fatalf("UpsertAdvisory(%s/%s): %v", a.Source, a.ID, err)
	}
	return id, changed
}

func vuln(t *testing.T, s *Store, id string) Vuln {
	t.Helper()
	v, ok, err := s.Vuln(t.Context(), id)
	if err != nil || !ok {
		t.Fatalf("Vuln(%s) = %v, %v", id, ok, err)
	}
	return v
}

func TestUpsertAdvisory_newAndRepeat(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	a := source.Advisory{
		Source: "osv", ID: "PYSEC-2026-1", Aliases: []string{"ghsa-aaaa-bbbb-cccc"}, Summary: "osv summary",
		URL: "https://osv.dev/PYSEC-2026-1", Published: t0, Modified: t0.Add(time.Hour), Severity: source.SeverityHigh,
		CVSSScore: 7.5, CVSSVector: "CVSS:3.1/AV:N", CWEs: []string{"CWE-79"},
		Affected: []source.Affected{{Package: source.PackageRef{Ecosystem: "PyPI", Name: "litellm"},
			Ranges: []vercmp.Range{{Introduced: "0", Fixed: "1.2"}}, Versions: []string{"1.0"}}},
		Raw: json.RawMessage(`{"id":"PYSEC-2026-1"}`),
	}
	id, changed := upsert(t, s, a, t0)
	if id != "GHSA-AAAA-BBBB-CCCC" || !changed {
		t.Fatalf("first upsert = %s, %v; want the GHSA id, changed", id, changed)
	}
	v := vuln(t, s, "pysec-2026-1")
	if v.ID != id || v.Summary != "osv summary" || v.Severity != source.SeverityHigh || v.CVSSScore != 7.5 ||
		v.CVSSVector != "CVSS:3.1/AV:N" || !reflect.DeepEqual(v.CWEs, []string{"CWE-79"}) || !v.Published.Equal(t0) ||
		!v.Modified.Equal(t0.Add(time.Hour)) || !v.FirstSeen.Equal(t0) {
		t.Errorf("vuln = %+v", v)
	}
	recs, err := s.Records(ctx, id)
	if err != nil || len(recs) != 1 || !reflect.DeepEqual(recs[0].Affected, a.Affected) ||
		string(recs[0].Raw) != string(a.Raw) {
		t.Fatalf("records = %+v, %v", recs, err)
	}

	if _, changed := upsert(t, s, a, t0.Add(time.Hour)); changed {
		t.Error("an identical repeat reported changed")
	}
	a.Summary = "new summary"
	if _, changed := upsert(t, s, a, t0.Add(2*time.Hour)); !changed {
		t.Error("a new summary reported unchanged")
	}
	if v := vuln(t, s, id); v.Summary != "new summary" {
		t.Errorf("summary = %q, want it recomputed", v.Summary)
	}
}

func TestUpsertAdvisory_renameMovesFindingsAndSignal(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	ghsa := "GHSA-1111-2222-3333"
	id, _ := upsert(t, s, source.Advisory{Source: "ghsa", ID: ghsa, Summary: "ghsa text", Severity: source.SeverityMedium}, t0)
	if id != ghsa {
		t.Fatalf("id = %s", id)
	}
	f := Finding{VulnID: id, ProductID: "p", Component: "p", Running: "1", Version: "1", Verdict: VerdictAffected,
		Level: LevelSoon, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &f); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSignal(ctx, Signal{VulnID: id, ExploitRef: "x.yaml"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutLLMOutput(ctx, LLMOutput{VulnID: id, Kind: "plain", Model: "m", InputHash: "h", Output: "o", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddActivity(ctx, Activity{At: t0, Kind: "finding-new", VulnID: id, Text: "x"}); err != nil {
		t.Fatal(err)
	}

	cve := "CVE-2026-114938"
	id2, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: cve, Aliases: []string{ghsa}, Summary: "nvd text",
		Severity: source.SeverityCritical, CVSSScore: 9.8}, t0.Add(time.Hour))
	if id2 != cve {
		t.Fatalf("id = %s, want the vuln renamed to the CVE", id2)
	}
	if ids, _ := s.VulnIDs(ctx); !reflect.DeepEqual(ids, []string{cve}) {
		t.Errorf("vulns = %v, want one", ids)
	}
	v := vuln(t, s, ghsa)
	if v.ID != cve || v.Summary != "ghsa text" || v.Severity != source.SeverityCritical || v.CVSSScore != 9.8 ||
		!v.FirstSeen.Equal(t0) {
		t.Errorf("vuln = %+v", v)
	}
	if got, _, _ := s.Finding(ctx, f.ID); got.VulnID != cve {
		t.Errorf("finding vuln = %s, want it renamed", got.VulnID)
	}
	if sg, _ := s.Signal(ctx, cve); sg.ExploitRef != "x.yaml" {
		t.Errorf("signal = %+v, want it renamed", sg)
	}
	if _, ok, _ := s.LLMOutput(ctx, cve, "plain"); !ok {
		t.Error("llm output did not follow the rename")
	}
	if act, _ := s.RecentActivity(ctx, 10); len(act) != 1 || act[0].VulnID != cve {
		t.Errorf("activity = %+v, want its vuln renamed", act)
	}
	if al, _ := s.Aliases(ctx, cve); !reflect.DeepEqual(al, []string{ghsa}) {
		t.Errorf("aliases = %v", al)
	}

	// A lower CVE number (numerically, not as text) takes over.
	low := "CVE-2026-99999"
	id3, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "PYSEC-9", Aliases: []string{low, cve}}, t0)
	if id3 != low {
		t.Errorf("id = %s, want %s", id3, low)
	}
}

func TestUpsertAdvisory_bridgeMerges(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	a, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "PYSEC-1", Summary: "osv"}, t0)
	b, _ := upsert(t, s, source.Advisory{Source: "wpvuln", ID: "WPV-2", Summary: "wp", Severity: source.SeverityLow}, t0.Add(time.Hour))
	if a == b {
		t.Fatal("two unrelated advisories share a vuln")
	}
	save := func(vulnID, running string, firstSeen time.Time) int64 {
		f := Finding{VulnID: vulnID, ProductID: "p", Component: "c", Running: running, Version: "1",
			Verdict: VerdictUnknown, Level: LevelWatch, FirstSeen: firstSeen, LastSeen: firstSeen}
		if _, _, err := s.SaveFinding(ctx, &f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	// Collision on running "1": b's row is older and wins; a's row goes with its alert and mute.
	fa1 := save(a, "1", t0.Add(time.Hour))
	fb1 := save(b, "1", t0)
	// Collision on running "2": a's row is older and wins.
	fa2 := save(a, "2", t0)
	fb2 := save(b, "2", t0.Add(time.Hour))
	fb3 := save(b, "3", t0)
	if _, err := s.QueueAlert(ctx, &Alert{FindingID: fa1, Dedup: "fa1", Level: LevelWatch, Title: "t", Body: "b", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMute(ctx, Mute{FindingID: fa1, MutedAt: t0, Level: LevelWatch}); err != nil {
		t.Fatal(err)
	}
	// Both signals: b's is newer and stays. Both llm outputs: a's (the older vuln) stays.
	if err := s.PutSignal(ctx, Signal{VulnID: a, ExploitRef: "old"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSignal(ctx, Signal{VulnID: b, ExploitRef: "new"}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a, b} {
		if err := s.PutLLMOutput(ctx, LLMOutput{VulnID: id, Kind: "plain", Model: "m", InputHash: id, Output: id, CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}

	id, _ := upsert(t, s, source.Advisory{Source: "ghsa", ID: "GHSA-X", Aliases: []string{"PYSEC-1", "WPV-2"}, Summary: ""}, t0.Add(2*time.Hour))
	if id != "GHSA-X" {
		t.Fatalf("id = %s, want the GHSA id", id)
	}
	if ids, _ := s.VulnIDs(ctx); !reflect.DeepEqual(ids, []string{"GHSA-X"}) {
		t.Fatalf("vulns = %v, want one merged", ids)
	}
	v := vuln(t, s, "WPV-2")
	if v.Summary != "osv" || v.Severity != source.SeverityLow || !v.FirstSeen.Equal(t0) {
		t.Errorf("merged vuln = %+v", v)
	}
	if al, _ := s.Aliases(ctx, id); !reflect.DeepEqual(al, []string{"PYSEC-1", "WPV-2"}) {
		t.Errorf("aliases = %v", al)
	}
	if recs, _ := s.Records(ctx, id); len(recs) != 3 {
		t.Errorf("records = %d, want 3", len(recs))
	}
	fs, err := s.Findings(ctx, FindingQuery{VulnID: id})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, f := range fs {
		got[f.ID] = true
	}
	if want := map[int64]bool{fb1: true, fa2: true, fb3: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("findings = %v, want %v (fa1 %d, fb2 %d gone)", got, want, fa1, fb2)
	}
	if al, _ := s.AlertsFor(ctx, fa1); len(al) != 0 {
		t.Errorf("alerts of the dropped finding = %v", al)
	}
	if _, ok, _ := s.Mute(ctx, fa1); ok {
		t.Error("mute of the dropped finding survived")
	}
	if sg, _ := s.Signal(ctx, id); sg.ExploitRef != "new" {
		t.Errorf("signal = %+v, want the newer one", sg)
	}
	if o, ok, _ := s.LLMOutput(ctx, id, "plain"); !ok || o.Output != a {
		t.Errorf("llm output = %+v, %v; want the older vuln's", o, ok)
	}
}

// Of two findings that collide in a merge the one that stays counts as pushed when either was, or the hook hears of it
// twice.
func TestUpsertAdvisory_mergeKeepsHookFinding(t *testing.T) {
	const older, newer = "PYSEC-1", "WPV-2"
	for _, pushed := range []string{older, newer} {
		t.Run(pushed, func(t *testing.T) {
			s := open(t)
			addProduct(t, s, "p")
			upsert(t, s, source.Advisory{Source: "osv", ID: older}, t0)
			upsert(t, s, source.Advisory{Source: "wpvuln", ID: newer}, t0.Add(time.Hour))
			fs := map[string]Finding{older: saveAt(t, s, older, "1", t0), newer: saveAt(t, s, newer, "1", t0.Add(time.Hour))}
			if err := s.QueueFindingHook(t.Context(), []HookFinding{{FindingID: fs[pushed].ID, Level: LevelSoon}},
				[]byte(`{}`), nil, t0); err != nil {
				t.Fatal(err)
			}
			upsert(t, s, source.Advisory{Source: "ghsa", ID: "GHSA-X", Aliases: []string{older, newer}}, t0)
			got, err := s.HookFindings(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			id := fs[older].ID
			if want := map[int64]HookFinding{id: {FindingID: id, Level: LevelSoon, QueuedAt: t0}}; !reflect.DeepEqual(got, want) {
				t.Errorf("pushed = %+v, want %+v", got, want)
			}
		})
	}
}

// A compose-image row follows its vuln to the new id; of two that collide the queued one stays.
func TestUpsertAdvisory_movesHookComposes(t *testing.T) {
	const pysec, wpv, ghsa = "PYSEC-1", "WPV-2", "GHSA-X"
	row := func(vulnID, fixedIn string) HookCompose {
		h := composeRow(vulnID)
		h.FixedIn = fixedIn
		return h
	}
	for _, tc := range []struct {
		name            string
		aliases         []string // of the advisory that brings the GHSA id
		queued, waiting []HookCompose
		want            []string // fixed version and whether it is queued
	}{
		{name: "rename", aliases: []string{pysec}, queued: []HookCompose{row(pysec, "1")},
			waiting: []HookCompose{row(pysec, "2")}, want: []string{"1 true", "2 false"}},
		{name: "rename, new id has rows", aliases: []string{pysec},
			queued:  []HookCompose{row(pysec, "1"), row(ghsa, "2"), row(pysec, "3"), row(ghsa, "3")},
			waiting: []HookCompose{row(ghsa, "1"), row(pysec, "2")},
			want:    []string{"1 true", "2 true", "3 true"}},
		{name: "merge", aliases: []string{pysec, wpv},
			queued:  []HookCompose{row(pysec, "1"), row(wpv, "2"), row(wpv, "3")},
			waiting: []HookCompose{row(wpv, "1"), row(pysec, "2"), row(pysec, "4"), row(wpv, "4")},
			want:    []string{"1 true", "2 true", "3 true", "4 false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			upsert(t, s, source.Advisory{Source: "osv", ID: pysec}, t0)
			upsert(t, s, source.Advisory{Source: "wpvuln", ID: wpv}, t0.Add(time.Hour))
			if err := s.QueueComposeHook(t.Context(), tc.queued, []byte(`{}`), nil, t0); err != nil {
				t.Fatal(err)
			}
			for _, h := range tc.waiting {
				h.CheckedAt = t0
				putCheck(t, s, h)
			}
			if id, _ := upsert(t, s, source.Advisory{Source: "ghsa", ID: ghsa, Aliases: tc.aliases}, t0); id != ghsa {
				t.Fatalf("id = %s, want %s", id, ghsa)
			}
			got := ids(hookComposes(t, s), func(h HookCompose) string {
				if h.VulnID != ghsa {
					t.Errorf("row left at %s", h.VulnID)
				}
				return h.FixedIn + " " + strconv.FormatBool(h.QueuedAt != nil)
			})
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("rows = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUpsertAdvisory_withdrawnIgnored(t *testing.T) {
	s := open(t)
	cve := "CVE-2026-1"
	upsert(t, s, source.Advisory{Source: "nvd", ID: cve, Summary: "nvd", Details: "nvd details", Severity: source.SeverityMedium,
		CVSSScore: 5, CVSSVector: "v5", CWEs: []string{"CWE-2"}, Published: t0.Add(time.Hour), Modified: t0}, t0)
	upsert(t, s, source.Advisory{Source: "ghsa", ID: "GHSA-W", Aliases: []string{cve}, Summary: "ghsa",
		Severity: source.SeverityCritical, CVSSScore: 10, Withdrawn: true}, t0)
	upsert(t, s, source.Advisory{Source: "osv", ID: "OSV-1", Aliases: []string{cve}, Summary: "osv",
		Severity: source.SeverityLow, CVSSScore: 5, CVSSVector: "other", CWEs: []string{"CWE-1", "CWE-2"},
		Published: t0, Modified: t0.Add(time.Hour)}, t0)
	v := vuln(t, s, cve)
	if v.Summary != "osv" || v.Details != "nvd details" || v.Severity != source.SeverityMedium || v.CVSSScore != 5 ||
		v.CVSSVector != "other" || !reflect.DeepEqual(v.CWEs, []string{"CWE-1", "CWE-2"}) || !v.Published.Equal(t0) ||
		!v.Modified.Equal(t0.Add(time.Hour)) {
		t.Errorf("vuln = %+v, want the withdrawn ghsa record ignored", v)
	}
}

func TestSignal_roundTrip(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-5"}, t0)
	if sg, err := s.Signal(ctx, id); err != nil || !reflect.DeepEqual(sg, Signal{VulnID: id}) {
		t.Errorf("empty signal = %+v, %v", sg, err)
	}
	added := t0
	want := Signal{VulnID: id, KEVAdded: &added, KEVDue: t0.Add(24 * time.Hour), KEVRansomware: true, EPSS: 0.5,
		EPSSPercentile: 0.9, EPSSDate: t0, ExploitRef: "cves/x.yaml", RedHatSeverity: source.SeverityHigh,
		RedHatScore: 8.1, RedHatChecked: t0, UpdatedAt: t0.Add(time.Minute)}
	if err := s.PutSignal(ctx, want, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if sg, err := s.Signal(ctx, id); err != nil || !reflect.DeepEqual(sg, want) {
		t.Errorf("signal = %+v, %v; want %+v", sg, err, want)
	}
	if err := s.PutSignal(ctx, Signal{VulnID: id, EPSS: 0.7}, t0); err != nil {
		t.Fatal(err)
	}
	if sg, _ := s.Signal(ctx, id); sg.EPSS != 0 || sg.KEVAdded != nil {
		t.Errorf("signal = %+v, want EPSS without a date dropped and the row replaced", sg)
	}
}

func TestVulnsByID(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	a, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2026-7"},
		Summary: "first", Severity: source.SeverityHigh, CWEs: []string{"CWE-79"}, Published: t0}, t0)
	b, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "PYSEC-2026-9", Summary: "second"}, t0)

	got, err := s.VulnsByID(ctx, []string{a, "GHSA-AAAA-BBBB-CCCC", "GONE-1", b, a})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Vuln{a: vuln(t, s, a), b: vuln(t, s, b)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("VulnsByID = %+v, want %+v (alias and missing id absent)", got, want)
	}
}

func TestUpsertAdvisory_affectedMergesAcrossAsks(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	wp := source.PackageRef{Ecosystem: "WordPress", Name: "wordpress"}
	jdk21 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-21"}
	jdk25 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}
	ask := func(aff ...source.Affected) source.Advisory {
		return source.Advisory{Source: "wpvuln", ID: "WPV-1", Summary: "core", Affected: aff}
	}
	// Two running versions, two asks in one pass: both stay.
	upsert(t, s, ask(source.Affected{Package: wp, Versions: []string{"7.0.9"}}), t0)
	id, changed := upsert(t, s, ask(source.Affected{Package: wp, Versions: []string{"7.1.4"}}), t0)
	if !changed {
		t.Error("a new version reported unchanged")
	}
	// Two JDK majors with their own ranges.
	upsert(t, s, ask(source.Affected{Package: jdk21, Ranges: []vercmp.Range{{Introduced: "21", Fixed: "21.0.9"}}}), t0)
	upsert(t, s, ask(source.Affected{Package: jdk25, Ranges: []vercmp.Range{{Introduced: "25", Fixed: "25.0.2"}}}), t0)
	want := []source.Affected{
		{Package: wp, Versions: []string{"7.0.9", "7.1.4"}},
		{Package: jdk21, Ranges: []vercmp.Range{{Introduced: "21", Fixed: "21.0.9"}}},
		{Package: jdk25, Ranges: []vercmp.Range{{Introduced: "25", Fixed: "25.0.2"}}},
	}
	recs, err := s.Records(ctx, id)
	if err != nil || len(recs) != 1 || !reflect.DeepEqual(recs[0].Affected, want) {
		t.Fatalf("affected = %+v, %v; want %+v", recs, err, want)
	}
	// The next pass asks the same again: nothing changed.
	if _, changed := upsert(t, s, ask(source.Affected{Package: wp, Versions: []string{"7.0.9"}}), t0.Add(time.Hour)); changed {
		t.Error("a repeat reported changed")
	}
}

// A package marked complete gets its stored entry replaced; other packages of the record keep theirs.
func TestUpsertAdvisory_completeReplaces(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	v9 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v9"}
	v8 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v8"}
	r9 := vercmp.Range{Introduced: "9.0.0", LastAffected: "9.9.1", Fixed: "9.9.2"}
	r8 := vercmp.Range{Introduced: "8.0.0", LastAffected: "8.40.0"}
	r7 := vercmp.Range{Introduced: "7.0.0"}
	ask := func(complete []source.PackageRef, aff ...source.Affected) source.Advisory {
		return source.Advisory{Source: "ghsa", ID: "GHSA-2M5G-G83X-JQP7", Affected: aff, Complete: complete}
	}
	affected := func(id string) []source.Affected {
		t.Helper()
		recs, err := s.Records(ctx, id)
		if err != nil || len(recs) != 1 {
			t.Fatalf("records = %+v, %v", recs, err)
		}
		return recs[0].Affected
	}
	// As stored before: all three majors merged under v9, and v8's own entry from its product.
	upsert(t, s, ask(nil, source.Affected{Package: v8, Ranges: []vercmp.Range{r8}}), t0)
	upsert(t, s, ask(nil, source.Affected{Package: v9, Ranges: []vercmp.Range{r9, r8, r7}}), t0)

	id, changed := upsert(t, s, ask([]source.PackageRef{v9}, source.Affected{Package: v9, Ranges: []vercmp.Range{r9}}), t0.Add(time.Hour))
	want := []source.Affected{{Package: v8, Ranges: []vercmp.Range{r8}}, {Package: v9, Ranges: []vercmp.Range{r9}}}
	if got := affected(id); !changed || !reflect.DeepEqual(got, want) {
		t.Fatalf("replaced = %+v (changed %v), want %+v", got, changed, want)
	}
	// A complete answer without an entry for v9 clears it; v8 stays.
	if _, changed := upsert(t, s, ask([]source.PackageRef{v9}), t0.Add(4*time.Hour)); !changed {
		t.Error("clearing reported unchanged")
	}
	if got, want := affected(id), []source.Affected{{Package: v8, Ranges: []vercmp.Range{r8}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("cleared = %+v, want %+v", got, want)
	}
}
