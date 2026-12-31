package poll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	content := image(rev1, baseSBOM...)
	content.Programs = map[sbom.Package][]sbom.Program{
		{Ecosystem: "Go", Name: "stdlib", Version: "1.22.1"}: {
			{Path: "/usr/local/bin/cosign", Main: "github.com/sigstore/cosign/v3"}},
		{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.22.0"}: {{Path: "/radar", Main: "github.com/trick77/radar"}}}
	e.src.content["sha256:d1"] = content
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
		"npm:left-pad#2 bundled 1.3.0 npm/left-pad 1.0.0",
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
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad#2 1.3.0 1.3.1 1.0.0",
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
		case "stdlib": // only in a program copied from upstream
			if fx.Patchable(f) || fx.Reason(f) != patch.ReasonUpstream || f.Upstream != "cosign" {
				t.Errorf("stdlib patchable %v, reason %s, upstream %q", fx.Patchable(f), fx.Reason(f), f.Upstream)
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

// A registry that wants a login is the image's state: the scan says what to set, the registry source stays clean, and
// the log has it once until an inspect succeeded.
func TestOwnImageLoginRequired(t *testing.T) {
	e := newOwnEnv(t)
	var logs bytes.Buffer
	e.p.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
	const warning = `level=WARN msg="registry login required" repository=` + ownRepo + " registry=ghcr.io\n"
	answer := func(err error) {
		e.src.mu.Lock()
		defer e.src.mu.Unlock()
		e.src.inspectErr["sha256:d1"] = err
	}
	refused := fmt.Errorf("registry ghcr.io: trick77/radar: %w", registry.ErrLoginRequired)
	noSBOM := image(rev1)
	noSBOM.HasSBOM = false // stays due, so every slow pass inspects again
	e.src.content["sha256:d1"] = noSBOM
	answer(refused)
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)

	if in, _, _ := e.src.counts(); in != 2 {
		t.Fatalf("%d inspects, want 2: the slow pass retries", in)
	}
	if scs := e.scans(t); len(scs) != 1 || scs[0].SBOMStatus != scanError ||
		scs[0].SBOMError != "login required: set BACKEND_REGISTRY_AUTH for ghcr.io" ||
		scs[0].NPMStatus != scanError || scs[0].NPMError != "image config unreadable" {
		t.Errorf("scans = %+v", scs)
	}
	if st := e.state(t, SrcRegistry); st.LastErr != nil || st.ErrText != "" {
		t.Errorf("registry state = %+v, want no failure", st)
	}
	if as := e.activity(t, "source-error"); len(as) != 0 {
		t.Errorf("activity = %+v", as)
	}
	if out := logs.String(); strings.Count(out, warning) != 1 || strings.Contains(out, "source failed") {
		t.Errorf("log after two passes = %q, want one %q", out, warning)
	}

	answer(nil)
	e.run(t, e.p.PassSlow)
	if scs := e.scans(t); scs[0].SBOMStatus != scanMissing || scs[0].SBOMError != "" {
		t.Errorf("scans with a login = %+v", scs)
	}
	answer(refused)
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassSlow)
	if n := strings.Count(logs.String(), warning); n != 2 {
		t.Errorf("%d warnings after the login was lost, want 2", n)
	}

	// Any other error is the registry's still.
	answer(errors.New("registry ghcr.io: trick77/radar: status 401"))
	e.run(t, e.p.PassSlow)
	if st := e.state(t, SrcRegistry); !strings.Contains(st.ErrText, "status 401") {
		t.Errorf("registry state = %+v, want the failure", st)
	}
	if as := e.activity(t, "source-error"); len(as) != 1 {
		t.Errorf("activity = %+v, want the failure", as)
	}

	// The registry answering again ends that failure, though the image still wants a login.
	answer(refused)
	e.run(t, e.p.PassSlow)
	if st := e.state(t, SrcRegistry); st.ErrText != "" || st.LastOK == nil || !st.LastOK.After(*st.LastErr) {
		t.Errorf("registry state = %+v, want the failure over", st)
	}
}

// A configured login the registry rejects is told from a missing one, in the scan and in the log, which has each once
// until the other comes.
func TestOwnImageLoginRejected(t *testing.T) {
	e := newOwnEnv(t)
	var logs bytes.Buffer
	e.p.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
	required := fmt.Errorf("registry ghcr.io: trick77/radar: %w", registry.ErrLoginRequired)
	rejected := fmt.Errorf("registry ghcr.io: trick77/radar: %w, %w", registry.ErrLoginRequired, registry.ErrLoginRejected)
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	for i, step := range []struct {
		err                            error
		text                           string
		requiredLogged, rejectedLogged int // warnings so far
	}{
		{required, "login required: set BACKEND_REGISTRY_AUTH for ghcr.io", 1, 0},
		{rejected, "login for ghcr.io rejected: check BACKEND_REGISTRY_AUTH", 1, 1},
		{rejected, "login for ghcr.io rejected: check BACKEND_REGISTRY_AUTH", 1, 1},
		{required, "login required: set BACKEND_REGISTRY_AUTH for ghcr.io", 2, 1},
	} {
		e.src.mu.Lock()
		e.src.inspectErr["sha256:d1"] = step.err
		e.src.mu.Unlock()
		e.run(t, e.p.PassSlow)
		if in, _, _ := e.src.counts(); in != i+1 {
			t.Fatalf("step %d: %d inspects", i, in)
		}
		if scs := e.scans(t); len(scs) != 1 || scs[0].SBOMStatus != scanError || scs[0].SBOMError != step.text {
			t.Errorf("step %d: scans = %+v, want %q", i, scs, step.text)
		}
		if st := e.state(t, SrcRegistry); st.LastErr != nil || st.LastOK == nil {
			t.Errorf("step %d: registry state = %+v, want ok", i, st)
		}
		const attrs = " repository=" + ownRepo + " registry=ghcr.io\n"
		req := strings.Count(logs.String(), `level=WARN msg="registry login required"`+attrs)
		rej := strings.Count(logs.String(), `level=WARN msg="registry login rejected"`+attrs)
		if req != step.requiredLogged || rej != step.rejectedLogged {
			t.Errorf("step %d: %d required and %d rejected warnings, want %d and %d", i, req, rej, step.requiredLogged,
				step.rejectedLogged)
		}
	}
}

// Another image's real failure in the same pass still fails the registry source, whichever comes first.
func TestOwnImageLoginRequiredBesideFailure(t *testing.T) {
	for _, down := range []string{"sha256:d1", "sha256:d2"} {
		t.Run(down, func(t *testing.T) {
			e := newOwnEnv(t)
			for _, d := range []string{"sha256:d1", "sha256:d2"} {
				e.src.inspectErr[d] = fmt.Errorf("registry ghcr.io: %w", registry.ErrLoginRequired)
			}
			e.src.inspectErr[down] = errors.New("registry ghcr.io: trick77/radar: status 503")
			e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0", "sha256:d2": "1.1.0"})
			e.run(t, e.p.PassFast)
			if in, _, _ := e.src.counts(); in != 2 {
				t.Fatalf("%d inspects, want 2", in)
			}
			if st := e.state(t, SrcRegistry); !strings.Contains(st.ErrText, "status 503") || st.LastOK != nil {
				t.Errorf("registry state = %+v, want the failure", st)
			}
		})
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

// mute mutes the open own-image finding of vuln at running and returns it.
func (e *env) mute(t *testing.T, vuln, running string) store.Finding {
	t.Helper()
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		if f.VulnID == vuln && f.Running == running {
			if err := e.st.SetMute(ctx, store.Mute{FindingID: f.ID, MutedAt: e.clk.Now(), Level: f.Level}); err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	t.Fatalf("no open finding of %s at %s", vuln, running)
	return store.Finding{}
}

func (e *env) muted(t *testing.T, id int64) bool {
	t.Helper()
	ms, err := e.st.Mutes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, ok := ms[id]
	return ok
}

// A new version whose contents cannot be read yet neither resolves nor raises anything: the old version's contents
// and findings stay until the new version's are stored, then the findings still affecting it carry over.
func TestOwnImageVersionChangeWhileScanFails(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM[3], baseSBOM[4], baseSBOM[5])
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)
	want := []string{
		"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.0.0",
		"GO-2026-0002 golang.org/x/text v0.14.0  1.0.0",
		"GO-2026-0003 stdlib 1.22.1 1.22.3 1.0.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Fatalf("findings = %v", got)
	}
	text := e.mute(t, "GO-2026-0002", "1.0.0")
	news, resolved := len(e.activity(t, "finding-new")), len(e.activity(t, "finding-resolved"))
	comps := e.components(t)

	// 1.1.0 keeps x/net and x/text affected, moves stdlib past its fix; the registry fails its first read.
	e.src.mu.Lock()
	e.src.content["sha256:d2"] = image(rev2, baseSBOM[3], baseSBOM[4],
		sbom.Package{Ecosystem: "Go", Name: "stdlib", Version: "1.22.3"})
	e.src.npmNoUI["trick77/radar@"+rev2] = true
	e.src.inspectErr["sha256:d2"] = errors.New("registry ghcr.io: trick77/radar: status 503")
	e.src.mu.Unlock()
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d2": "1.1.0"})
	e.run(t, e.p.PassFast)
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Errorf("findings while the scan fails = %v, want %v", got, want)
	}
	if got := e.components(t); !slices.Equal(got, comps) {
		t.Errorf("components while the scan fails = %v, want %v", got, comps)
	}
	if !e.muted(t, text.ID) {
		t.Error("mute lost while the scan fails")
	}
	if n, r := len(e.activity(t, "finding-new")), len(e.activity(t, "finding-resolved")); n != news || r != resolved {
		t.Errorf("activity while the scan fails: %d new, %d resolved; want %d, %d", n, r, news, resolved)
	}

	// The retry reads it: the still-affected findings continue at 1.1.0, stdlib resolves.
	e.src.mu.Lock()
	delete(e.src.inspectErr, "sha256:d2")
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	want = []string{
		"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.1.0",
		"GO-2026-0002 golang.org/x/text v0.14.0  1.1.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Errorf("findings after the retry = %v, want %v", got, want)
	}
	if n := len(e.activity(t, "finding-new")); n != news {
		t.Errorf("finding-new = %d, want %d: the findings carry over", n, news)
	}
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		if f.VulnID == "GO-2026-0002" && (!e.muted(t, f.ID) || !f.FirstSeen.Equal(text.FirstSeen)) {
			t.Errorf("x/text at 1.1.0 = %+v (muted %v), want the mute and first_seen of %+v", f, e.muted(t, f.ID), text)
		}
	}
	for _, c := range e.components(t) {
		if !strings.HasSuffix(c, " 1.1.0") {
			t.Errorf("component %q kept after the new version's scan", c)
		}
	}
}

// Each part waits on its own: a new version whose SBOM is read but whose package-lock is not moves the SBOM's
// components and findings over and keeps the npm ones of the version before.
func TestOwnImageNPMFailsOnNewVersion(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM[3])
	e.src.npm["trick77/radar@"+rev1] = []repofile.Package{{Name: "left-pad", Version: "1.3.0"}}
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)
	news := len(e.activity(t, "finding-new"))

	e.src.mu.Lock()
	e.src.content["sha256:d2"] = image(rev2, baseSBOM[3])
	e.src.npmErr["trick77/radar@"+rev2] = errors.New("repofile: status 502")
	e.src.npm["trick77/radar@"+rev2] = []repofile.Package{{Name: "left-pad", Version: "1.3.0"}}
	e.src.mu.Unlock()
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d2": "1.1.0"})
	e.run(t, e.p.PassFast)
	wantC := []string{
		"golang.org/x/net bundled v0.22.0 Go/golang.org/x/net 1.1.0",
		"npm:left-pad bundled 1.3.0 npm/left-pad 1.0.0",
	}
	if got := e.components(t); !slices.Equal(got, wantC) {
		t.Errorf("components = %v, want %v", got, wantC)
	}
	wantF := []string{
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad 1.3.0 1.3.1 1.0.0",
		"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.1.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, wantF) {
		t.Errorf("findings = %v, want %v", got, wantF)
	}

	e.src.mu.Lock()
	delete(e.src.npmErr, "trick77/radar@"+rev2)
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	wantF = []string{
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad 1.3.0 1.3.1 1.1.0",
		"GO-2026-0001 golang.org/x/net v0.22.0 0.23.0 1.1.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, wantF) {
		t.Errorf("healed findings = %v, want %v", got, wantF)
	}
	if got := e.components(t); len(got) != 2 || !strings.HasSuffix(got[1], " 1.1.0") {
		t.Errorf("healed components = %v", got)
	}
	if n := len(e.activity(t, "finding-new")); n != news {
		t.Errorf("finding-new = %d, want %d", n, news)
	}
}

// A pass in which no reported digest has a version keeps the product as it is; the next one with the version
// changes nothing.
func TestOwnImageVersionUnknownForAPass(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM...)
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)
	findings, comps, scans := e.ownFindings(t), e.components(t), e.scans(t)
	if len(findings) == 0 {
		t.Fatal("no findings")
	}
	m := e.mute(t, "GO-2026-0001", "1.0.0")
	news, resolved := len(e.activity(t, "finding-new")), len(e.activity(t, "finding-resolved"))

	for _, v := range []string{"", "1.0.0"} {
		e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": v})
		e.run(t, e.p.PassFast)
		if got := e.ownFindings(t); !slices.Equal(got, findings) {
			t.Errorf("version %q: findings = %v, want %v", v, got, findings)
		}
		if got := e.components(t); !slices.Equal(got, comps) {
			t.Errorf("version %q: components = %v", v, got)
		}
		if got := e.scans(t); len(got) != len(scans) {
			t.Errorf("version %q: scans = %+v", v, got)
		}
		if !e.muted(t, m.ID) {
			t.Errorf("version %q: mute lost", v)
		}
		if n, r := len(e.activity(t, "finding-new")), len(e.activity(t, "finding-resolved")); n != news || r != resolved {
			t.Errorf("version %q: %d new, %d resolved; want %d, %d", v, n, r, news, resolved)
		}
	}
	if in, _, _ := e.src.counts(); in != 1 {
		t.Errorf("inspects = %d, want 1", in)
	}

	// A scan that says the SBOM was read while no component of its version is stored is read again.
	if err := e.st.PruneBundled(ctx, ownID, nil); err != nil {
		t.Fatal(err)
	}
	e.run(t, e.p.PassFast)
	if in, _, _ := e.src.counts(); in != 2 {
		t.Errorf("inspects after the components went = %d, want 2", in)
	}
	if got := e.components(t); !slices.Equal(got, comps) {
		t.Errorf("components after the re-read = %v", got)
	}
}

// A package at several versions in one image: each copy is judged, named by its place in version order.
func TestOwnImageCopies(t *testing.T) {
	e := newOwnEnv(t)
	e.src.bundled = append(e.src.bundled, bundledAdv("GO-2026-0005", source.SeverityHigh, goNet,
		vercmp.Range{Introduced: "0.20.0", Fixed: "0.22.0"}))
	e.src.content["sha256:d1"] = image(rev1,
		sbom.Package{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.21.0"},
		sbom.Package{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.17.0"})
	e.src.npm["trick77/radar@"+rev1] = []repofile.Package{{Name: "left-pad", Version: "1.2.0"},
		{Name: "left-pad", Version: "1.1.0"}}
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)
	want := []string{
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad 1.1.0 1.3.1 1.0.0",
		"GHSA-PAD1-PAD1-PAD1 npm:left-pad#2 1.2.0 1.3.1 1.0.0",
		"GO-2026-0001 golang.org/x/net v0.17.0 0.23.0 1.0.0",
		"GO-2026-0001 golang.org/x/net#2 v0.21.0 0.23.0 1.0.0",
		"GO-2026-0005 golang.org/x/net#2 v0.21.0 0.22.0 1.0.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Fatalf("findings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var nested store.Finding
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		if f.Component == "npm:left-pad#2" {
			nested = f
		}
	}
	if err := e.st.SetMute(ctx, store.Mute{FindingID: nested.ID, MutedAt: e.clk.Now(), Level: nested.Level}); err != nil {
		t.Fatal(err)
	}

	// A retag bumps the nested copy, still affected: the same finding, mute kept.
	e.src.content["sha256:d2"] = image(rev2, baseSBOM[3])
	e.src.npm["trick77/radar@"+rev2] = []repofile.Package{{Name: "left-pad", Version: "1.1.0"},
		{Name: "left-pad", Version: "1.2.1"}}
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d2": "1.0.0"})
	e.run(t, e.p.PassFast)
	var bumped *store.Finding
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		if f.Component == "npm:left-pad#2" {
			bumped = &f
		}
	}
	if bumped == nil || bumped.ID != nested.ID || bumped.Version != "1.2.1" || !e.muted(t, nested.ID) {
		t.Errorf("bumped copy = %+v (muted %v), want finding %d at 1.2.1, muted", bumped, e.muted(t, nested.ID),
			nested.ID)
	}
}

func TestUpstreamPrograms(t *testing.T) {
	own := sbom.Program{Path: "/agent", Main: "github.com/Trick77/ship/agent"}
	cosign := sbom.Program{Path: "/ko-app/cosign", Main: "github.com/sigstore/cosign/v3"}
	compose := sbom.Program{Path: "/plugins/docker-compose", Main: "github.com/docker/compose/v5"}
	for _, tt := range []struct {
		name, pkg, owner string
		programs         []sbom.Program
		want             string
	}{
		{"upstream only", "stdlib", "trick77", []sbom.Program{compose, cosign, cosign}, "cosign, docker-compose"},
		{"own too", "stdlib", "trick77", []sbom.Program{cosign, own}, ""},
		{"the program itself", "github.com/sigstore/cosign/v3", "trick77", []sbom.Program{cosign}, ""},
		{"module without a host", "stdlib", "trick77", []sbom.Program{{Path: "/server", Main: "backend"}}, ""},
		{"main module unknown", "stdlib", "trick77", []sbom.Program{cosign, {Path: "/odd"}}, ""},
		{"binary unknown", "stdlib", "trick77", []sbom.Program{cosign, {}}, ""},
		{"owner unknown", "stdlib", "", []sbom.Program{cosign}, ""},
		{"no program", "openssl", "trick77", nil, ""},
	} {
		if got := upstreamPrograms(tt.pkg, tt.programs, tt.owner); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The own copy keeps the plain name whichever version is higher. Without a program of its own (a fork that keeps its
// module path) an image has none from upstream either.
func TestBundledUpstream(t *testing.T) {
	std := func(v string) sbom.Package { return sbom.Package{Ecosystem: "Go", Name: "stdlib", Version: v} }
	bundled := func(comp, v, upstream string) store.Bundled {
		return store.Bundled{Component: comp, Ecosystem: "Go", Name: "stdlib", Version: v, Upstream: upstream}
	}
	cosign := []sbom.Program{{Path: "/cosign", Main: "github.com/sigstore/cosign/v3"}}
	own := []sbom.Program{{Path: "/agent", Main: "github.com/trick77/ship/agent"}}
	for _, tt := range []struct {
		name     string
		programs map[sbom.Package][]sbom.Program
		want     []store.Bundled
	}{
		{"upstream older", map[sbom.Package][]sbom.Program{std("1.27.4"): cosign, std("1.27.5"): own},
			[]store.Bundled{bundled("stdlib", "1.27.5", ""), bundled("stdlib#2", "1.27.4", "cosign")}},
		{"upstream newer", map[sbom.Package][]sbom.Program{std("1.27.4"): own, std("1.27.5"): cosign},
			[]store.Bundled{bundled("stdlib", "1.27.4", ""), bundled("stdlib#2", "1.27.5", "cosign")}},
		{"no own program", map[sbom.Package][]sbom.Program{std("1.27.4"): cosign, std("1.27.5"): cosign},
			[]store.Bundled{bundled("stdlib", "1.27.4", ""), bundled("stdlib#2", "1.27.5", "")}},
	} {
		c := ImageContent{Packages: []sbom.Package{std("1.27.4"), std("1.27.5")}, Programs: tt.programs}
		if got := sbomBundled(c, "trick77/ship"); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v\nwant %v", tt.name, got, tt.want)
		}
	}
}

// An SBOM read by an older version is read again in the slow pass. While the registry does not have the digest any
// more its contents stay valid: a new vuln is still found.
func TestOwnImageStaleSBOM(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM...)
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.scan(t)
	before := len(e.ownFindings(t))
	sc := e.scans(t)[0]
	sc.SBOMStale = true
	if err := e.st.PutImageScan(ctx, sc); err != nil {
		t.Fatal(err)
	}

	e.src.mu.Lock()
	e.src.inspectErr["sha256:d1"] = errors.New("registry ghcr.io: trick77/radar: status 404")
	e.src.bundled = append(e.src.bundled, bundledAdv("GO-2026-0009", source.SeverityCritical, goNet,
		vercmp.Range{Fixed: "0.24.0"}))
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassFast)
	if got := e.scans(t)[0]; got.SBOMStatus != scanOK || !got.SBOMStale {
		t.Errorf("scan after a failed read = %+v", got)
	}
	if got := e.ownFindings(t); len(got) != before+1 {
		t.Errorf("findings = %q, want the new vuln too", got)
	}

	content := image(rev1, baseSBOM...)
	content.Programs = map[sbom.Package][]sbom.Program{
		{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.22.0"}: {{Path: "/cosign", Main: "github.com/sigstore/cosign/v3"}},
		{Ecosystem: "Go", Name: "stdlib", Version: "1.22.1"}:            {{Path: "/radar", Main: "github.com/trick77/radar"}}}
	e.src.mu.Lock()
	delete(e.src.inspectErr, "sha256:d1")
	e.src.content["sha256:d1"] = content
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	if got := e.scans(t)[0]; got.SBOMStatus != scanOK || got.SBOMStale {
		t.Errorf("scan after the read = %+v", got)
	}
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		if want := map[string]string{"golang.org/x/net": "cosign"}[f.Component]; f.Upstream != want {
			t.Errorf("%s upstream = %q, want %q", f.Component, f.Upstream, want)
		}
	}
}

func TestBundledCopies(t *testing.T) {
	got := sbomBundled(image(rev1, []sbom.Package{
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.13-1~deb12u1"},
		{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.21.0"},
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"},
		{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.17.0"},
		{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.21.0"},
		{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.9.0"},
		{Ecosystem: "PyPI", Name: "x", Version: "1"},
	}...), "trick77/radar")
	want := []store.Bundled{
		{Component: "deb:openssl", Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"},
		{Component: "deb:openssl#2", Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.13-1~deb12u1"},
		{Component: "golang.org/x/net", Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.9.0"},
		{Component: "golang.org/x/net#2", Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.17.0"},
		{Component: "golang.org/x/net#3", Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.21.0"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("sbomBundled =\n%v\nwant\n%v", got, want)
	}
	npm := npmBundled([]repofile.Package{{Name: "a", Version: "2.0.0"}, {Name: "a", Version: "10.0.0"},
		{Name: "b", Version: "1.0.0"}, {Name: "a", Version: "2.0.0"}})
	wantNPM := []store.Bundled{
		{Component: "npm:a", Ecosystem: "npm", Name: "a", Version: "2.0.0"},
		{Component: "npm:a#2", Ecosystem: "npm", Name: "a", Version: "10.0.0"},
		{Component: "npm:b", Ecosystem: "npm", Name: "b", Version: "1.0.0"},
	}
	if !slices.Equal(npm, wantNPM) {
		t.Errorf("npmBundled =\n%v\nwant\n%v", npm, wantNPM)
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

// inspector counts the Inspect calls and answers img and err.
type inspector struct {
	mu  sync.Mutex
	n   int
	img registry.Image
	err error
}

func (i *inspector) Inspect(_ context.Context, _, _, _ string) (registry.Image, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return i.img, i.err
}

func (i *inspector) Digest(_ context.Context, _, tag string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return "sha256:" + tag, i.err
}

func TestInspectImageRefusesForeignRepository(t *testing.T) {
	ins := &inspector{img: registry.Image{Labels: map[string]string{"a": "b"}, SBOM: []byte("not json")}}
	own := func(r string) bool { return r == ownRepo }
	s := NewSources(nil, SourceConfig{Inspector: ins, OwnImage: own})
	if _, err := s.InspectImage(ctx, "evil.example/trick77/radar", "sha256:d1", ""); !errors.Is(err, ErrNotOwnImage) {
		t.Errorf("foreign repository: %v", err)
	}
	if _, err := s.LatestImage(ctx, "evil.example/trick77/radar"); !errors.Is(err, ErrNotOwnImage) {
		t.Errorf("foreign repository's latest: %v", err)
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

func TestInspectImageKeepsLoginRequired(t *testing.T) {
	ins := &inspector{err: fmt.Errorf("registry ghcr.io: %w", registry.ErrLoginRequired)}
	s := NewSources(nil, SourceConfig{Inspector: ins, OwnImage: func(string) bool { return true }, GitHubToken: "tok"})
	if _, err := s.InspectImage(ctx, ownRepo, "sha256:d1", ""); !errors.Is(err, registry.ErrLoginRequired) {
		t.Errorf("err = %v, want ErrLoginRequired in its chain", err)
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
		k := KnownRecord{Modified: a.Modified, Packages: map[source.PackageRef]bool{}, Affected: a.Affected}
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

// realOSV is the fake's sources with the real BundledAdvisories.
type realOSV struct {
	*fake
	real Sources
}

func (r realOSV) BundledAdvisories(ctx context.Context, qs []osv.Query, have map[string]KnownRecord) ([]source.Advisory,
	error) {
	return r.real.BundledAdvisories(ctx, qs, have)
}

// A record OSV changes so the installed version is no longer affected drops out of the batch answer: it is read
// again once and its finding resolves; one OSV no longer has resolves too. Later passes read neither again.
func TestBundledRecordDropped(t *testing.T) {
	const m1, m2 = "2026-11-01T00:00:00Z", "2026-11-05T00:00:00Z"
	rec := func(id, modified, events string) string {
		return fmt.Sprintf(`{"id":%q,"modified":%q,"published":"2026-01-01T00:00:00Z","affected":[{"package":`+
			`{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[%s]}]}]}`, id, modified, events)
	}
	o := &osvServer{reqs: map[string]int{}, hits: map[string][]map[string]string{
		"left-pad@1.3.0": {{"id": "GHSA-nofx-nofx-nofx", "modified": m1}, {"id": "GHSA-gone-gone-gone", "modified": m1}},
		"left-pad@1.1.0": {{"id": "GHSA-nofx-nofx-nofx", "modified": m1}},
	}, records: map[string]string{
		"GHSA-nofx-nofx-nofx": rec("GHSA-nofx-nofx-nofx", m1, `{"introduced":"0"}`),
		"GHSA-gone-gone-gone": rec("GHSA-gone-gone-gone", m1, `{"introduced":"1.2.0"}`),
	}}
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	e := newOwnEnv(t)
	e.p = New(Options{Store: e.st, Sources: realOSV{fake: e.src, real: NewSources(nil, SourceConfig{OSVURL: srv.URL})},
		Now: e.clk.Now})
	e.src.content["sha256:d1"] = image(rev1)
	e.src.npm["trick77/radar@"+rev1] = []repofile.Package{{Name: "left-pad", Version: "1.3.0"},
		{Name: "left-pad", Version: "1.1.0"}}
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.run(t, e.p.PassFast)
	want := []string{
		"GHSA-GONE-GONE-GONE npm:left-pad#2 1.3.0  1.0.0",
		"GHSA-NOFX-NOFX-NOFX npm:left-pad 1.1.0  1.0.0",
		"GHSA-NOFX-NOFX-NOFX npm:left-pad#2 1.3.0  1.0.0",
	}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	nofx, gone := "/v1/vulns/GHSA-nofx-nofx-nofx", "/v1/vulns/GHSA-gone-gone-gone"
	if o.count(nofx) != 1 || o.count(gone) != 1 {
		t.Fatalf("record reads = %v", o.reqs)
	}

	// Upstream: the no-fix record gets a fix at 1.3.0 (1.1.0 stays affected), the other one is deleted.
	o.mu.Lock()
	o.hits["left-pad@1.3.0"] = nil
	o.records["GHSA-nofx-nofx-nofx"] = rec("GHSA-nofx-nofx-nofx", m2, `{"introduced":"0"},{"fixed":"1.3.0"}`)
	delete(o.records, "GHSA-gone-gone-gone")
	o.mu.Unlock()
	e.run(t, e.p.PassFast)
	want = []string{"GHSA-NOFX-NOFX-NOFX npm:left-pad 1.1.0 1.3.0 1.0.0"}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Errorf("findings after the change = %v, want %v", got, want)
	}
	if o.count(nofx) != 2 || o.count(gone) != 2 {
		t.Errorf("record reads after the change = %v, want each read once more", o.reqs)
	}

	// The batch still names the no-fix record for 1.1.0 at its old modified time, nothing else is dropped.
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	if o.count(nofx) != 2 || o.count(gone) != 2 || o.count("/v1/querybatch") != 4 {
		t.Errorf("later record reads = %v, want none", o.reqs)
	}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Errorf("later findings = %v, want %v", got, want)
	}
}

// A Debian entry rated unimportant raises nothing. One stored before that rule, the record unchanged at OSV, goes:
// the record is read again once, its finding resolves, later passes read nothing.
func TestBundledDebianUnimportant(t *testing.T) {
	const m1, m2 = "2026-11-01T00:00:00Z", "2026-11-05T00:00:00Z"
	recAt := func(id, modified, urgency string) string {
		return fmt.Sprintf(`{"id":%q,"modified":%q,"published":"2026-01-01T00:00:00Z","affected":[{"package":`+
			`{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],`+
			`"ecosystem_specific":{"urgency":%q}}]}`, id, modified, urgency)
	}
	rec := func(id, urgency string) string { return recAt(id, m1, urgency) }
	const old, fresh = "DEBIAN-CVE-2026-0001", "DEBIAN-CVE-2026-0002"
	o := &osvServer{reqs: map[string]int{}, hits: map[string][]map[string]string{
		"openssl@3.0.11-1~deb12u2": {{"id": old, "modified": m1}, {"id": fresh, "modified": m1}},
	}, records: map[string]string{old: rec(old, "low"), fresh: rec(fresh, "unimportant")}}
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	e := newOwnEnv(t)
	e.p = New(Options{Store: e.st, Sources: realOSV{fake: e.src, real: NewSources(nil, SourceConfig{OSVURL: srv.URL})},
		Now: e.clk.Now})
	e.src.content["sha256:d1"] = image(rev1, sbom.Package{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"})
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.run(t, e.p.PassFast)
	want := []string{old + " deb:openssl 3.0.11-1~deb12u2  1.0.0"}
	if got := e.ownFindings(t); !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	oldPath, freshPath := "/v1/vulns/"+old, "/v1/vulns/"+fresh
	if o.count(oldPath) != 1 || o.count(freshPath) != 1 {
		t.Fatalf("record reads = %v", o.reqs)
	}

	// What an earlier version stored of a record rated unimportant: the entry, with the record as it still is.
	a, ok, err := osv.Convert(json.RawMessage(rec(old, "low")), debSSL)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	a.Raw = json.RawMessage(rec(old, "unimportant"))
	if _, _, err := e.st.UpsertAdvisory(ctx, a, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	o.mu.Lock()
	o.records[old] = rec(old, "unimportant")
	o.mu.Unlock()
	e.run(t, e.p.PassFast)
	if got := e.ownFindings(t); len(got) != 0 {
		t.Errorf("findings after = %v, want none", got)
	}
	if o.count(oldPath) != 2 || o.count(freshPath) != 1 {
		t.Errorf("record reads after = %v, want the stored one read once more", o.reqs)
	}
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	if o.count(oldPath) != 2 || o.count(freshPath) != 1 {
		t.Errorf("later record reads = %v, want none", o.reqs)
	}
	if got := e.ownFindings(t); len(got) != 0 {
		t.Errorf("later findings = %v, want none", got)
	}

	// Debian touches the record, still unimportant: read once more, the stored one takes the new time, then nothing.
	o.mu.Lock()
	o.hits["openssl@3.0.11-1~deb12u2"][0]["modified"] = m2
	o.records[old] = recAt(old, m2, "unimportant")
	o.mu.Unlock()
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	if o.count(oldPath) != 3 || o.count(freshPath) != 1 {
		t.Errorf("record reads after a touch = %v, want the touched one read once", o.reqs)
	}
}

// An entry rated unimportant that was stored before that rule goes too when the batch no longer names its record.
func TestBundledDebianUnimportantNotNamed(t *testing.T) {
	const m1, id = "2026-11-01T00:00:00Z", "DEBIAN-CVE-2026-0001"
	rec := func(urgency string) string {
		return fmt.Sprintf(`{"id":%q,"modified":%q,"published":"2026-01-01T00:00:00Z","affected":[{"package":`+
			`{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],`+
			`"ecosystem_specific":{"urgency":%q}}]}`, id, m1, urgency)
	}
	o := &osvServer{reqs: map[string]int{}, hits: map[string][]map[string]string{},
		records: map[string]string{id: rec("unimportant")}}
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	e := newOwnEnv(t)
	e.p = New(Options{Store: e.st, Sources: realOSV{fake: e.src, real: NewSources(nil, SourceConfig{OSVURL: srv.URL})},
		Now: e.clk.Now})
	a, ok, err := osv.Convert(json.RawMessage(rec("low")), debSSL)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	a.Raw = json.RawMessage(rec("unimportant"))
	if _, _, err := e.st.UpsertAdvisory(ctx, a, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	e.src.content["sha256:d1"] = image(rev1, sbom.Package{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"})
	e.src.npmNoUI["trick77/radar@"+rev1] = true
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	if got := e.ownFindings(t); len(got) != 0 {
		t.Errorf("findings = %v, want none", got)
	}
	if n := o.count("/v1/vulns/" + id); n != 1 {
		t.Errorf("record reads = %d, want 1", n)
	}
}

// Debian names the CVE in upstream: the Debian record and another ecosystem's record of that CVE are one vuln.
func TestOSVUpstreamJoinsCVE(t *testing.T) {
	e := newEnv(t)
	raw := `{"id":"DEBIAN-CVE-2024-45490","modified":"2024-11-18T12:37:15Z","upstream":["CVE-2024-45490"],` +
		`"affected":[{"package":{"name":"expat","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM",` +
		`"events":[{"introduced":"0"},{"fixed":"2.5.0-1+deb12u1"}]}]}]}`
	deb, ok, err := osv.Convert(json.RawMessage(raw), source.PackageRef{Ecosystem: "Debian:12", Name: "expat"})
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	other := source.Advisory{Source: "ghsa", ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2024-45490"},
		Affected: []source.Affected{{Package: source.PackageRef{Ecosystem: "PyPI", Name: "x"}}}}
	var ids []string
	for _, a := range []source.Advisory{deb, other} {
		id, _, err := e.st.UpsertAdvisory(ctx, a, e.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if ids[0] != "CVE-2024-45490" || ids[1] != ids[0] {
		t.Errorf("vulns = %v, want both CVE-2024-45490", ids)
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
