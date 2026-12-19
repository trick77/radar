package poll

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/registry"
	"github.com/trick77/radar/internal/sbom"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/osv"
	"github.com/trick77/radar/internal/source/repofile"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	ownRepo = "ghcr.io/trick77/radar"
	ownID   = "trick77-radar"
	rev1    = "1111111111111111111111111111111111111111"
	rev2    = "2222222222222222222222222222222222222222"
)

var (
	goNet   = source.PackageRef{Ecosystem: "Go", Name: "golang.org/x/net"}
	goText  = source.PackageRef{Ecosystem: "Go", Name: "golang.org/x/text"}
	goStd   = source.PackageRef{Ecosystem: "Go", Name: "stdlib"}
	goCrypt = source.PackageRef{Ecosystem: "Go", Name: "golang.org/x/crypto"}
	debSSL  = source.PackageRef{Ecosystem: "Debian:12", Name: "openssl"}
	debZlib = source.PackageRef{Ecosystem: "Debian:12", Name: "zlib"}
	npmPad  = source.PackageRef{Ecosystem: "npm", Name: "left-pad"}
)

// newOwnEnv is an env with the own-image product of ownRepo and empty own-image answers.
func newOwnEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	if _, err := e.st.UpsertImageProduct(ctx, store.ImageProduct{ID: ownID, Name: "radar", Image: ownRepo},
		e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	e.src.content, e.src.inspectErr = map[string]ImageContent{}, map[string]error{}
	e.src.npm, e.src.npmNoUI, e.src.npmErr = map[string][]repofile.Package{}, map[string]bool{}, map[string]error{}
	e.src.bundled = []source.Advisory{
		bundledAdv("GO-2026-0001", source.SeverityCritical, goNet, vercmp.Range{Fixed: "0.23.0"}),
		bundledAdv("GO-2026-0002", source.SeverityCritical, goText, vercmp.Range{}),
		bundledAdv("GO-2026-0003", source.SeverityHigh, goStd, vercmp.Range{Fixed: "1.21.10"},
			vercmp.Range{Introduced: "1.22.0-0", Fixed: "1.22.3"}),
		bundledAdv("DSA-0001-1", source.SeverityHigh, debSSL, vercmp.Range{Fixed: "3.0.13-1~deb12u1"}),
		bundledAdv("DSA-0002-1", source.SeverityHigh, debZlib, vercmp.Range{Fixed: "1:1.2.13.dfsg-1"}),
		bundledAdv("GHSA-pad1-pad1-pad1", source.SeverityHigh, npmPad, vercmp.Range{Fixed: "1.3.1"}),
		bundledAdv("GO-2026-0004", source.SeverityHigh, goCrypt, vercmp.Range{Fixed: "0.2.0"}),
	}
	return e
}

func bundledAdv(id string, sev source.Severity, pkg source.PackageRef, rs ...vercmp.Range) source.Advisory {
	return source.Advisory{Source: "osv", ID: id, Severity: sev, Modified: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		Affected: []source.Affected{{Package: pkg, Ranges: rs}}}
}

// image is an image's content as the registry answers: the source and revision labels and an SBOM of pkgs.
func image(rev string, pkgs ...sbom.Package) ImageContent {
	return ImageContent{Labels: map[string]string{labelSource: "https://github.com/trick77/radar", labelRevision: rev},
		HasSBOM: true, Packages: pkgs}
}

// baseSBOM is the content of release 1.0.0.
var baseSBOM = []sbom.Package{
	{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"},
	{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}, // libssl3 and openssl: one source
	{Ecosystem: "Debian:12", Name: "zlib", Version: "1:1.2.13.dfsg-1"},
	{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.22.0"},
	{Ecosystem: "Go", Name: "golang.org/x/text", Version: "v0.14.0"},
	{Ecosystem: "Go", Name: "stdlib", Version: "1.22.1"},
}

// reportOwn stores one host's report of the own image: a container per digest, at its version.
func (e *env) reportOwn(t *testing.T, host, arch string, digests map[string]string) {
	t.Helper()
	h, err := e.st.AddHost(ctx, host, []byte("hash-"+host), e.clk.Now())
	if errors.Is(err, store.ErrHostExists) {
		h, _, err = e.st.HostByName(ctx, host)
	}
	if err != nil {
		t.Fatal(err)
	}
	var imgs []store.HostImage
	for d, v := range digests {
		imgs = append(imgs, store.HostImage{Socket: "/run/docker.sock", Container: "radar-" + d, Runtime: "docker",
			Image: ownRepo + ":" + v, Digest: d, ProductID: ownID, Version: v, VersionSource: "label"})
	}
	now := e.clk.Now()
	if _, err := e.st.PutHostReport(ctx, h.ID, store.HostReport{Arch: arch, HasImages: true, Images: imgs}, now, now,
		now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// components lists the own image's components as "name role version@running", sorted.
func (e *env) components(t *testing.T) []string {
	t.Helper()
	comps, err := e.st.Components(ctx, ownID)
	if err != nil {
		t.Fatal(err)
	}
	cvs, err := e.st.ComponentVersions(ctx, ownID)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range comps {
		pkgs, err := e.st.Packages(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, cv := range cvs {
			if cv.Component == c.Name {
				out = append(out, fmt.Sprintf("%s %s %s %s/%s %s", c.Name, c.Role, cv.Version, pkgs[0].Ecosystem,
					pkgs[0].Name, cv.Running))
			}
		}
	}
	slices.Sort(out)
	return out
}

// ownFindings lists the own image's open findings as "vuln component version fixed running", sorted.
func (e *env) ownFindings(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		out = append(out, fmt.Sprintf("%s %s %s %s %s", f.VulnID, f.Component, f.Version, f.FixedIn, f.Running))
	}
	slices.Sort(out)
	return out
}

func (e *env) scans(t *testing.T) []store.ImageScan {
	t.Helper()
	scs, err := e.st.ImageScans(ctx, ownID)
	if err != nil {
		t.Fatal(err)
	}
	return scs
}

func (f *fake) counts() (inspected, npm, batches int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.inspected), len(f.npmAsked), len(f.batches)
}

func TestOwnImageScan(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM...)
	e.src.npm["trick77/radar@"+rev1] = []repofile.Package{{Name: "left-pad", Version: "1.3.0"},
		{Name: "left-pad", Version: "1.1.0"}, {Name: "react", Version: "19.0.0"}}
	e.reportOwn(t, "a", "x86_64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)

	want := []string{
		"deb:openssl bundled 3.0.11-1~deb12u2 Debian:12/openssl 1.0.0",
		"deb:zlib bundled 1:1.2.13.dfsg-1 Debian:12/zlib 1.0.0",
		"golang.org/x/net bundled v0.22.0 Go/golang.org/x/net 1.0.0",
		"golang.org/x/text bundled v0.14.0 Go/golang.org/x/text 1.0.0",
		"npm:left-pad bundled 1.1.0 npm/left-pad 1.0.0",
		"npm:left-pad@1.3.0 bundled 1.3.0 npm/left-pad 1.0.0",
		"npm:react bundled 19.0.0 npm/react 1.0.0",
		"stdlib bundled 1.22.1 Go/stdlib 1.0.0",
	}
	if got := e.components(t); !slices.Equal(got, want) {
		t.Errorf("components\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	scs := e.scans(t)
	if len(scs) != 1 || scs[0].SBOMStatus != scanOK || scs[0].NPMStatus != scanOK || scs[0].Repo != "trick77/radar" ||
		scs[0].Revision != rev1 || scs[0].Version != "1.0.0" {
		t.Errorf("scans = %+v", scs)
	}
	if p := e.product(t, ownID); p.Repo != "trick77/radar" {
		t.Errorf("repo = %q", p.Repo)
	}
	e.src.mu.Lock()
	inspected := slices.Clone(e.src.inspected)
	e.src.mu.Unlock()
	if !slices.Equal(inspected, []string{"sha256:d1 amd64"}) {
		t.Errorf("inspected = %v (arch normalised to amd64)", inspected)
	}

	wantF := []string{
		"DSA-0001-1 deb:openssl 3.0.11-1~deb12u2 3.0.13-1~deb12u1 1.0.0",
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad 1.1.0 1.3.1 1.0.0",
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad@1.3.0 1.3.0 1.3.1 1.0.0",
		"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.0.0",
		"GO-2026-0002 golang.org/x/text v0.14.0  1.0.0",
		"GO-2026-0003 stdlib 1.22.1 1.22.3 1.0.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, wantF) {
		t.Errorf("findings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantF, "\n"))
	}

	// Patchability as the API and the alerts see it.
	prod := e.product(t, ownID)
	fx, err := patch.Load(ctx, e.st, prod)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		action := patch.Action(f.Level, fx.Patchable(f))
		switch f.Component {
		case "golang.org/x/net":
			if action != store.LevelNow {
				t.Errorf("x/net action = %s, want now", action)
			}
		case "golang.org/x/text":
			if action != patch.ActionNoFix || fx.Reason(f) != patch.ReasonUnknown {
				t.Errorf("x/text action = %s, reason %s; want nofix, unknown", action, fx.Reason(f))
			}
		}
	}

	// Every part is in an end state: later passes read nothing again, each fast pass asks OSV once.
	in, npm, batches := e.src.counts()
	if in != 1 || npm != 1 || batches != 1 {
		t.Fatalf("after the scan: %d inspects, %d npm reads, %d batches", in, npm, batches)
	}
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassFast)
	if in, npm, batches := e.src.counts(); in != 1 || npm != 1 || batches != 3 {
		t.Errorf("later: %d inspects, %d npm reads, %d batches; want 1, 1, 3", in, npm, batches)
	}
	e.src.mu.Lock()
	last := e.src.batches[len(e.src.batches)-1]
	e.src.mu.Unlock()
	if len(last) != 8 {
		t.Errorf("batch = %v, want the 8 (package, version) pairs", last)
	}
}

// Bundled components judged under their ecosystem's scheme, one table per ecosystem.
func TestJudgeBundled(t *testing.T) {
	pseudo := source.PackageRef{Ecosystem: "Go", Name: "example.com/pseudo"}
	semverNPM := source.PackageRef{Ecosystem: "npm", Name: "pkg"}
	deb := source.PackageRef{Ecosystem: "Debian:12", Name: "pkg"}
	idx := recordIndex{}
	add := func(id string, pkg source.PackageRef, rs ...vercmp.Range) {
		idx[pkg] = append(idx[pkg], candidate{vulnID: id, adv: source.Advisory{ID: id,
			Affected: []source.Affected{{Package: pkg, Ranges: rs}}}})
	}
	add("V-GO", pseudo, vercmp.Range{Fixed: "0.1.0"}, vercmp.Range{Introduced: "1.2.0", Fixed: "1.2.4"})
	add("V-STD", goStd, vercmp.Range{Fixed: "1.21.10"}, vercmp.Range{Introduced: "1.22.0-0", Fixed: "1.22.3"})
	add("V-NPM", semverNPM, vercmp.Range{Fixed: "2.0.0"})
	add("V-DEB", deb, vercmp.Range{Fixed: "1:2.3-1"})
	type row struct {
		ver, fixed string // fixed "-" = not affected
	}
	tables := []struct {
		name string
		pkg  source.PackageRef
		vuln string
		rows []row
	}{
		{"go", pseudo, "V-GO", []row{
			{"v0.0.0-20230101000000-abcdef123456", "0.1.0"},
			{"v0.1.0", "-"},
			{"v1.2.3", "1.2.4"},
			{"v1.2.4", "-"},
		}},
		{"stdlib", goStd, "V-STD", []row{
			{"1.21.9", "1.21.10"},
			{"1.21.10", "-"},
			{"1.22.0", "1.22.3"},
			{"1.22.3", "-"},
			{"1.23.0", "-"},
		}},
		{"npm", semverNPM, "V-NPM", []row{
			{"1.9.9", "2.0.0"},
			{"2.0.0-rc.1", "2.0.0"},
			{"2.0.0", "-"},
		}},
		{"debian", deb, "V-DEB", []row{
			{"1:2.2-4", "1:2.3-1"},
			{"2.9-1", "1:2.3-1"}, // epoch 0 sorts below epoch 1
			{"1:2.3-1~deb12u1", "1:2.3-1"},
			{"1:2.3-1", "-"},
			{"1:2.3-1+deb12u1", "-"},
		}},
	}
	for _, tb := range tables {
		t.Run(tb.name, func(t *testing.T) {
			for _, r := range tb.rows {
				vd, hit := judgeScheme(idx, []source.PackageRef{tb.pkg}, r.ver, true)[tb.vuln]
				switch {
				case r.fixed == "-" && hit:
					t.Errorf("%s: %+v, want not affected", r.ver, vd)
				case r.fixed != "-" && (!hit || vd.v != source.AffectedYes || vd.fixed != r.fixed):
					t.Errorf("%s: %+v (hit %v), want affected, fixed %s", r.ver, vd, hit, r.fixed)
				}
			}
		})
	}
	// A watchlist component keeps ForEcosystem: npm is no ecosystem there, so its versions stay unknown.
	if vd := judgeComponent(idx, []source.PackageRef{semverNPM}, "1.9.9")["V-NPM"]; vd.v != source.AffectedUnknown {
		t.Errorf("watchlist npm = %+v, want unknown", vd)
	}
}

func TestOwnImageSBOMMissing(t *testing.T) {
	e := newOwnEnv(t)
	noSBOM := image(rev1)
	noSBOM.HasSBOM = false
	e.src.content["sha256:d1"] = noSBOM
	e.src.npm["trick77/radar@"+rev1] = []repofile.Package{{Name: "left-pad", Version: "1.3.0"}}
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.run(t, e.p.PassFast)

	if scs := e.scans(t); len(scs) != 1 || scs[0].SBOMStatus != scanMissing || scs[0].NPMStatus != scanOK {
		t.Fatalf("scans = %+v", scs)
	}
	if got := e.ownFindings(t); !slices.Equal(got, []string{"GHSA-PAD1-PAD1-PAD1 npm:left-pad 1.3.0 1.3.1 1.0.0"}) {
		t.Errorf("findings = %v", got)
	}
	// The slow pass retries the missing SBOM, not the npm part; once the SBOM is there, its components and findings
	// come in that pass.
	e.run(t, e.p.PassSlow)
	if in, npm, _ := e.src.counts(); in != 2 || npm != 1 {
		t.Errorf("after a retry: %d inspects, %d npm reads; want 2, 1", in, npm)
	}
	// A retry the registry fails leaves the npm part read before alone.
	e.src.mu.Lock()
	e.src.inspectErr["sha256:d1"] = errors.New("registry ghcr.io: trick77/radar: status 503")
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	if scs := e.scans(t); scs[0].SBOMStatus != scanError || scs[0].NPMStatus != scanOK {
		t.Fatalf("failed retry scans = %+v", scs)
	}
	if got := e.ownFindings(t); len(got) != 1 {
		t.Errorf("after a failed retry = %v", got)
	}
	e.src.mu.Lock()
	delete(e.src.inspectErr, "sha256:d1")
	e.src.content["sha256:d1"] = image(rev1, sbom.Package{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.22.0"})
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	if scs := e.scans(t); len(scs) != 1 || scs[0].SBOMStatus != scanOK || scs[0].NPMStatus != scanOK {
		t.Fatalf("healed scans = %+v", scs)
	}
	want := []string{"GHSA-PAD1-PAD1-PAD1 npm:left-pad 1.3.0 1.3.1 1.0.0", "GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.0.0"}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Errorf("healed findings = %v", got)
	}
	// Healed, the slow pass reads nothing more.
	e.run(t, e.p.PassSlow)
	if in, npm, _ := e.src.counts(); in != 4 || npm != 1 {
		t.Errorf("after healing: %d inspects, %d npm reads; want 4, 1", in, npm)
	}
}

func TestOwnImageRepoUnreadable(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM[3])
	key := "trick77/radar@" + rev1
	e.src.npmErr[key] = errors.New("repofile: trick77/radar ship.yaml@" + rev1 + ": status 403\nbody")
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.run(t, e.p.PassFast)

	scs := e.scans(t)
	if len(scs) != 1 || scs[0].SBOMStatus != scanOK || scs[0].NPMStatus != scanError ||
		scs[0].NPMError != "repofile: trick77/radar ship.yaml@"+rev1+": status 403 body" {
		t.Fatalf("scans = %+v", scs)
	}
	if got := e.ownFindings(t); !slices.Equal(got, []string{"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.0.0"}) {
		t.Errorf("findings = %v", got)
	}
	// The fast pass does not retry; the slow pass retries the npm part only, and a failed retry keeps the SBOM's.
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)
	if in, npm, _ := e.src.counts(); in != 1 || npm != 2 {
		t.Errorf("after a retry: %d inspects, %d npm reads; want 1, 2", in, npm)
	}
	if got := e.ownFindings(t); len(got) != 1 {
		t.Errorf("after a failed retry = %v", got)
	}
	e.src.mu.Lock()
	delete(e.src.npmErr, key)
	e.src.npm[key] = []repofile.Package{{Name: "left-pad", Version: "1.3.0"}}
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	if scs := e.scans(t); scs[0].NPMStatus != scanOK || scs[0].NPMError != "" {
		t.Errorf("healed = %+v", scs[0])
	}
	if got := e.ownFindings(t); len(got) != 2 {
		t.Errorf("healed findings = %v", got)
	}
}

// A config the registry does not give fails both parts and the registry source; no repo label fails the npm part.
func TestOwnImageInspectFails(t *testing.T) {
	e := newOwnEnv(t)
	e.src.inspectErr["sha256:d1"] = errors.New("registry ghcr.io: trick77/radar: status 503")
	noLabel := image("", baseSBOM[3])
	noLabel.Labels = map[string]string{labelSource: "https://gitlab.com/x/y"}
	e.src.content["sha256:d2"] = noLabel
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0", "sha256:d2": "1.1.0"})
	e.run(t, e.p.PassFast)

	byDigest := map[string]store.ImageScan{}
	for _, sc := range e.scans(t) {
		byDigest[sc.Digest] = sc
	}
	if sc := byDigest["sha256:d1"]; sc.SBOMStatus != scanError || sc.NPMStatus != scanError ||
		sc.NPMError != "image config unreadable" || !strings.Contains(sc.SBOMError, "status 503") {
		t.Errorf("d1 = %+v", sc)
	}
	if sc := byDigest["sha256:d2"]; sc.SBOMStatus != scanOK || sc.NPMStatus != scanError ||
		sc.NPMError != "label "+labelSource+" is no GitHub repo: https://gitlab.com/x/y" {
		t.Errorf("d2 = %+v", sc)
	}
	if st := e.state(t, SrcRegistry); !strings.Contains(st.ErrText, "status 503") {
		t.Errorf("registry state = %+v", st)
	}
	if _, npm, _ := e.src.counts(); npm != 0 {
		t.Errorf("npm read %d times without a repo", npm)
	}
}

func TestOwnImageBaseline(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM...)
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.src.batchErr = errors.New("osv: querybatch: status 503")
	e.scan(t)
	if p := e.product(t, ownID); p.BaselineAt != nil {
		t.Fatal("baselined while the batch failed")
	}
	if st := e.state(t, SrcOSV); st.ErrText == "" {
		t.Errorf("osv state = %+v", st)
	}
	if scs := e.scans(t); scs[0].NPMStatus != scanNone {
		t.Errorf("npm = %q, want none", scs[0].NPMStatus)
	}

	e.src.mu.Lock()
	e.src.batchErr = nil
	e.src.mu.Unlock()
	e.run(t, e.p.PassFast)
	if p := e.product(t, ownID); p.BaselineAt != nil {
		t.Fatal("baselined before a slow and a daily pass")
	}
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	if p := e.product(t, ownID); p.BaselineAt == nil {
		t.Fatal("not baselined after scan, batch, slow and daily")
	}
	fs := e.findings(t, store.FindingQuery{ProductID: ownID})
	if len(fs) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range fs {
		if !f.Baseline {
			t.Errorf("finding %s %s is not a baseline finding", f.VulnID, f.Component)
		}
	}
	news := len(e.activity(t, "finding-new"))

	// A release adding a component after the baseline: its finding is news, and no component baseline is kept.
	e.src.mu.Lock()
	e.src.content["sha256:d2"] = image(rev2, append(slices.Clone(baseSBOM),
		sbom.Package{Ecosystem: "Go", Name: "golang.org/x/crypto", Version: "v0.1.0"})...)
	e.src.npmNoUI["trick77/radar@"+rev2] = true
	e.src.mu.Unlock()
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d2": "1.1.0"})
	e.run(t, e.p.PassFast)
	var crypto *store.Finding
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		if f.Component == "golang.org/x/crypto" {
			crypto = &f
		}
	}
	if crypto == nil || crypto.Baseline || crypto.Running != "1.1.0" {
		t.Fatalf("x/crypto finding = %+v", crypto)
	}
	if got := e.activity(t, "finding-new"); len(got) != news+1 || !strings.Contains(got[0].Text, "golang.org/x/crypto") {
		t.Errorf("finding-new = %+v", got)
	}
	cb, err := e.st.ComponentBaselines(ctx, ownID)
	if err != nil || len(cb) != 0 {
		t.Errorf("component baselines = %v, %v", cb, err)
	}
}

func TestOwnImageNewDigest(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM[3], baseSBOM[4])
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)

	// 1.1.0 moves x/net past its fix and drops x/text.
	e.src.content["sha256:d2"] = image(rev2, sbom.Package{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.23.0"})
	e.src.npmNoUI["trick77/radar@"+rev2] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d2": "1.1.0"})
	e.run(t, e.p.PassFast)
	if in, _, _ := e.src.counts(); in != 2 {
		t.Errorf("inspects = %d, want 2", in)
	}
	if got, want := e.components(t), []string{"golang.org/x/net bundled v0.23.0 Go/golang.org/x/net 1.1.0"}; !slices.Equal(got, want) {
		t.Errorf("components = %v, want %v", got, want)
	}
	if scs := e.scans(t); len(scs) != 1 || scs[0].Digest != "sha256:d2" {
		t.Errorf("scans = %+v", scs)
	}
	if got := e.ownFindings(t); len(got) != 0 {
		t.Errorf("findings = %v, want all resolved", got)
	}

	// A retag: a new digest of the same version is read again, and its content wins.
	e.src.content["sha256:d3"] = image(rev2, sbom.Package{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.22.0"})
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d3": "1.1.0"})
	e.run(t, e.p.PassFast)
	if in, _, _ := e.src.counts(); in != 3 {
		t.Errorf("inspects after the retag = %d, want 3", in)
	}
	if got := e.ownFindings(t); !slices.Equal(got, []string{"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.1.0"}) {
		t.Errorf("findings after the retag = %v", got)
	}
}

// A digest whose version is not known yet waits: nothing is read, no scan row written, no baseline.
func TestOwnImageNoVersion(t *testing.T) {
	e := newOwnEnv(t)
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": ""})
	e.scan(t)
	if in, _, batches := e.src.counts(); in != 0 || batches != 0 {
		t.Errorf("%d inspects, %d batches", in, batches)
	}
	if scs := e.scans(t); len(scs) != 0 {
		t.Errorf("scans = %+v", scs)
	}
	if p := e.product(t, ownID); p.BaselineAt != nil {
		t.Error("baselined without a scan")
	}
}

// inspector counts the Inspect calls and answers img.
type inspector struct {
	mu  sync.Mutex
	n   int
	img registry.Image
}

func (i *inspector) Inspect(_ context.Context, _, _, _ string) (registry.Image, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return i.img, nil
}

func TestInspectImageRefusesForeignRepository(t *testing.T) {
	ins := &inspector{img: registry.Image{Labels: map[string]string{"a": "b"}, SBOM: []byte("not json")}}
	own := func(r string) bool { return r == ownRepo }
	s := NewSources(nil, SourceConfig{Inspector: ins, OwnImage: own})
	if _, err := s.InspectImage(ctx, "evil.example/trick77/radar", "sha256:d1", ""); !errors.Is(err, ErrNotOwnImage) {
		t.Errorf("foreign repository: %v", err)
	}
	if _, err := NewSources(nil, SourceConfig{Inspector: ins}).InspectImage(ctx, ownRepo, "sha256:d1", ""); !errors.Is(err,
		ErrNotOwnImage) {
		t.Errorf("no matcher: %v", err)
	}
	if ins.n != 0 {
		t.Fatalf("inspected %d times", ins.n)
	}
	c, err := s.InspectImage(ctx, ownRepo, "sha256:d1", "")
	if err != nil || ins.n != 1 || !c.HasSBOM || c.SBOMErr == nil || c.Labels["a"] != "b" {
		t.Errorf("own = %+v, %v (%d calls)", c, err, ins.n)
	}
	if _, err := NewSources(nil, SourceConfig{OwnImage: own}).InspectImage(ctx, ownRepo, "sha256:d1", ""); err == nil {
		t.Error("inspected without a registry client")
	}
}

// osvServer is an OSV API: querybatch answers each (package@version) from hits, vulns from records; it counts the
// requests by path.
type osvServer struct {
	mu      sync.Mutex
	hits    map[string][]map[string]string // "name@version" → [{id, modified}]
	records map[string]string              // id → record JSON
	reqs    map[string]int
}

func (o *osvServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.reqs[r.URL.Path]++
	if r.URL.Path == "/v1/querybatch" {
		var req struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
				Version string                `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		type res struct {
			Vulns []map[string]string `json:"vulns"`
		}
		out := struct {
			Results []res `json:"results"`
		}{}
		for _, q := range req.Queries {
			out.Results = append(out.Results, res{Vulns: o.hits[q.Package.Name+"@"+q.Version]})
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/")
	if rec, found := o.records[id]; ok && found {
		_, _ = w.Write([]byte(rec))
		return
	}
	http.NotFound(w, r)
}

func (o *osvServer) count(path string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.reqs[path]
}

func osvRecord(id, modified string, fixed map[string]string) string {
	var affs []string
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for n := range fixed {
			if !yield(n) {
				return
			}
		}
	}) {
		affs = append(affs, fmt.Sprintf(`{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER",`+
			`"events":[{"introduced":"0"},{"fixed":%q}]}]}`, name, fixed[name]))
	}
	return fmt.Sprintf(`{"id":%q,"modified":%q,"published":"2026-01-01T00:00:00Z","affected":[%s]}`, id, modified,
		strings.Join(affs, ","))
}

// known is what the store would hold after upserting advs.
func known(have map[string]KnownRecord, advs []source.Advisory) {
	for _, a := range advs {
		k := KnownRecord{Modified: a.Modified, Packages: map[source.PackageRef]bool{}}
		for _, af := range a.Affected {
			k.Packages[af.Package] = true
		}
		have[a.ID] = k
	}
}

// The real batch: one querybatch per call, a record fetched only when new, modified later, or missing a hit
// package; a record hitting two queried packages carries both packages' ranges.
func TestBundledAdvisories(t *testing.T) {
	const m1, m2 = "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"
	o := &osvServer{reqs: map[string]int{}, hits: map[string][]map[string]string{
		"a@1.0.0": {{"id": "GHSA-1", "modified": m1}, {"id": "GHSA-2", "modified": m1}},
		"b@2.0.0": {{"id": "GHSA-1", "modified": m1}},
		"d@1.0.0": {{"id": "GHSA-3", "modified": m1}},
	}, records: map[string]string{
		"GHSA-1": osvRecord("GHSA-1", m1, map[string]string{"a": "1.0.1", "b": "2.0.1", "c": "3.0.1"}),
		"GHSA-2": osvRecord("GHSA-2", m1, map[string]string{"a": "1.1.0"}),
		"GHSA-3": osvRecord("GHSA-3", m1, map[string]string{"x": "1.0.0"}), // names no queried package
	}}
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	s := NewSources(nil, SourceConfig{OSVURL: srv.URL})
	pkg := func(n string) source.PackageRef { return source.PackageRef{Ecosystem: "npm", Name: n} }
	qs := []osv.Query{{Package: pkg("a"), Version: "1.0.0"}, {Package: pkg("b"), Version: "2.0.0"},
		{Package: pkg("d"), Version: "1.0.0"}}
	have := map[string]KnownRecord{}

	advs, err := s.BundledAdvisories(ctx, qs, have)
	if err != nil {
		t.Fatal(err)
	}
	if n := o.count("/v1/querybatch"); n != 1 {
		t.Errorf("batches = %d", n)
	}
	if n := o.count("/v1/vulns/GHSA-1") + o.count("/v1/vulns/GHSA-2") + o.count("/v1/vulns/GHSA-3"); n != 3 {
		t.Errorf("record fetches = %d, want 3", n)
	}
	if len(advs) != 2 {
		t.Fatalf("advisories = %+v", advs)
	}
	g1 := advs[slices.IndexFunc(advs, func(a source.Advisory) bool { return a.ID == "GHSA-1" })]
	var names []string
	for _, af := range g1.Affected {
		names = append(names, af.Package.Name)
	}
	if !slices.Equal(names, []string{"a", "b"}) || !slices.Equal(g1.Complete, []source.PackageRef{pkg("a"), pkg("b")}) {
		t.Errorf("GHSA-1 affected %v, complete %v; want a and b", names, g1.Complete)
	}
	known(have, advs)

	// Nothing new: one more batch, no record.
	if advs, err := s.BundledAdvisories(ctx, qs, have); err != nil || len(advs) != 0 {
		t.Errorf("second = %+v, %v", advs, err)
	}
	if b, r := o.count("/v1/querybatch"), o.count("/v1/vulns/GHSA-1")+o.count("/v1/vulns/GHSA-2")+
		o.count("/v1/vulns/GHSA-3"); b != 2 || r != 3 {
		t.Errorf("second: %d batches, %d record fetches; want 2, 3", b, r)
	}

	// GHSA-2 modified, and c now queried (GHSA-1 lacks it in the store): those two records only.
	o.mu.Lock()
	o.hits["a@1.0.0"][1]["modified"] = m2
	o.hits["c@3.0.0"] = []map[string]string{{"id": "GHSA-1", "modified": m1}}
	o.records["GHSA-2"] = osvRecord("GHSA-2", m2, map[string]string{"a": "1.1.0"})
	o.mu.Unlock()
	advs, err = s.BundledAdvisories(ctx, append(slices.Clone(qs), osv.Query{Package: pkg("c"), Version: "3.0.0"}), have)
	if err != nil {
		t.Fatal(err)
	}
	if o.count("/v1/vulns/GHSA-1") != 2 || o.count("/v1/vulns/GHSA-2") != 2 || o.count("/v1/vulns/GHSA-3") != 1 {
		t.Errorf("third: record fetches %v", o.reqs)
	}
	if len(advs) != 2 {
		t.Errorf("third = %+v", advs)
	}
}

// Host architectures map to OCI names; a stored reason is one clipped line.
func TestArchAndReason(t *testing.T) {
	if ociArch("aarch64") != "arm64" || ociArch("x86_64") != "amd64" || ociArch("") != "" || ociArch("riscv64") != "riscv64" {
		t.Error("ociArch")
	}
	if r := reason(errors.New(strings.Repeat("x", 400) + "\nnext")); len([]rune(r)) != maxReason || strings.Contains(r, "\n") {
		t.Errorf("reason = %q", r)
	}
}
