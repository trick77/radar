package inventory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/radar/internal/agentwire"
	"github.com/trick77/radar/internal/enroll"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

var ctx = context.Background()

const dropAfter = 7 * 24 * time.Hour

// svcEnv is a real store with a watchlist, a service over it and a settable clock.
type svcEnv struct {
	st      *store.Store
	svc     *Service
	now     time.Time
	kicks   []bool
	changes int
}

func newSvcEnv(t *testing.T, wl watch.Watchlist) *svcEnv {
	t.Helper()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &svcEnv{st: st, now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	if err := st.SyncWatchlist(ctx, wl, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(wl)
	return e
}

// service builds a service for wl over the env's store and clock.
func (e *svcEnv) service(wl watch.Watchlist) *Service {
	return New(Options{Store: e.st, Mapper: NewMapper(wl), Now: func() time.Time { return e.now },
		DropAfter: dropAfter, OnChange: func() { e.changes++ }, Kick: func(full bool) { e.kicks = append(e.kicks, full) }})
}

func (e *svcEnv) host(t *testing.T, name string) store.Host {
	t.Helper()
	h, err := e.st.AddHost(ctx, name, enroll.Hash("token-"+name), e.now)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (e *svcEnv) ingest(t *testing.T, h store.Host, rep agentwire.Report) {
	t.Helper()
	if err := e.svc.Ingest(ctx, h, rep); err != nil {
		t.Fatal(err)
	}
}

func (e *svcEnv) running(t *testing.T, id string) []store.RunningVersion {
	t.Helper()
	rvs, err := e.st.Running(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return rvs
}

func (e *svcEnv) images(t *testing.T) []store.HostImage {
	t.Helper()
	ims, err := e.st.HostImages(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ims
}

var testWatchlist = watch.Watchlist{Products: []watch.Product{
	{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm", Images: []string{"**/litellm"}},
	{ID: "php", Name: "PHP", Kind: watch.KindPHP, Running: []string{"8.3.30"}, Images: []string{"docker.io/library/php"}},
}}

func ctr(name, image string) agentwire.Container {
	return agentwire.Container{Runtime: "docker", Socket: "/run/docker.sock", Name: name, Image: image,
		ImageID: "sha256:img-" + name}
}

func report(cs []agentwire.Container, ps []agentwire.Package) agentwire.Report {
	return agentwire.Report{Schema: agentwire.Schema, AgentVersion: "0.1.0",
		Host:       agentwire.Host{Hostname: "web1", OSID: "debian", OSVersion: "12", Arch: "amd64"},
		Containers: cs, Packages: ps}
}

func TestIngest_assignsAndStores(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	lite := ctr("proxy", "ghcr.io/berriai/litellm:v1.98.4")
	lite.RepoDigests = []string{"ghcr.io/berriai/litellm@" + digest}
	rep := report([]agentwire.Container{lite, ctr("cache", "redis:7.4.1"), ctr("proxy", "ignored:1.0.0")}, nil)
	rep.Errors = []string{"podman: socket missing", "x"}
	e.ingest(t, h, rep)

	ims := e.images(t)
	if len(ims) != 2 {
		t.Fatalf("images = %+v, want the first of each name", ims)
	}
	cache, proxy := ims[0], ims[1]
	if proxy.ProductID != "litellm" || proxy.Version != "1.98.4" || proxy.Digest != digest ||
		proxy.Image != "ghcr.io/berriai/litellm:v1.98.4" || proxy.ImageID != "sha256:img-proxy" {
		t.Errorf("proxy = %+v", proxy)
	}
	if cache.ProductID != "" || cache.Version != "" || cache.Digest != "" {
		t.Errorf("unassigned cache = %+v", cache)
	}
	rvs := e.running(t, "litellm")
	if len(rvs) != 1 || rvs[0].Version != "1.98.4" || rvs[0].Source != store.SourceAgent || rvs[0].Hosts != 1 {
		t.Errorf("running = %+v", rvs)
	}
	got, ok, err := e.st.HostByName(ctx, "web1")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got.CollectError != "podman: socket missing; x" || got.ReportedName != "web1" || got.Arch != "amd64" ||
		got.LastSeen == nil {
		t.Errorf("host = %+v", got)
	}
	if len(e.kicks) != 1 || !e.kicks[0] || e.changes != 1 {
		t.Errorf("kicks = %v, changes = %d, want one full kick", e.kicks, e.changes)
	}
}

func TestIngest_unknownVersionNotRunning(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("php", "php:8.3-apache")},
		[]agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: "not a version"}}))
	ims := e.images(t)
	if len(ims) != 1 || ims[0].ProductID != "php" || ims[0].Version != "" {
		t.Errorf("images = %+v", ims)
	}
	pkgs, err := e.st.HostPackages(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].ProductID != "" || pkgs[0].Version != "not a version" {
		t.Errorf("packages = %+v", pkgs)
	}
	if rvs := e.running(t, "php"); len(rvs) != 1 || rvs[0].Source != store.SourceFile {
		t.Errorf("php running = %+v", rvs)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 0 {
		t.Errorf("litellm running = %+v", rvs)
	}
	if len(e.kicks) != 0 || e.changes != 1 {
		t.Errorf("kicks = %v, changes = %d", e.kicks, e.changes)
	}
}

func TestIngest_nilKeepsEmptyClears(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")},
		[]agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4"}}))
	e.now = e.now.Add(GoneAfter + time.Minute)
	e.ingest(t, h, report(nil, nil))
	if ims := e.images(t); len(ims) != 1 {
		t.Fatalf("images after a nil section = %+v", ims)
	}
	e.ingest(t, h, report([]agentwire.Container{}, nil))
	if ims := e.images(t); len(ims) != 0 {
		t.Errorf("images after an empty section = %+v", ims)
	}
	pkgs, err := e.st.HostPackages(ctx, 0)
	if err != nil || len(pkgs) != 1 {
		t.Errorf("packages = %+v, %v", pkgs, err)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 {
		t.Errorf("running (package still seen) = %+v", rvs)
	}
}

func TestIngest_skipsOddEntries(t *testing.T) {
	over := strings.Repeat("x", maxString+1)
	for _, tc := range []struct {
		name string
		mod  func(*agentwire.Report)
		// wantImages and wantPackages are how many of the report's two containers and two packages are stored.
		wantImages, wantPackages int
		wantNote                 string
	}{
		{"long image", func(r *agentwire.Report) { r.Containers[0].Image = over }, 1, 2,
			"1 entries skipped by the hub: container 0: a field is longer than 512 bytes"},
		{"long image id", func(r *agentwire.Report) { r.Containers[1].ImageID = over }, 1, 2, "container 1"},
		{"long name", func(r *agentwire.Report) { r.Containers[0].Name = over }, 1, 2, "container 0"},
		{"long socket", func(r *agentwire.Report) { r.Containers[0].Socket = over }, 1, 2, "container 0"},
		{"runtime", func(r *agentwire.Report) { r.Containers[0].Runtime = "lxc" }, 1, 2, "runtime"},
		{"empty socket", func(r *agentwire.Report) { r.Containers[0].Socket = "" }, 1, 2, "empty socket or name"},
		{"empty name", func(r *agentwire.Report) { r.Containers[0].Name = "" }, 1, 2, "empty socket or name"},
		{"long package", func(r *agentwire.Report) { r.Packages[0].Name = over }, 2, 1, "package 0"},
		{"empty ecosystem", func(r *agentwire.Report) { r.Packages[0].Ecosystem = "" }, 2, 1, "package 0: empty"},
		{"empty package name", func(r *agentwire.Report) { r.Packages[1].Name = "" }, 2, 1, "package 1: empty"},
		{"empty version", func(r *agentwire.Report) { r.Packages[0].Version = "" }, 2, 1, "package 0: empty"},
		{"two skipped", func(r *agentwire.Report) {
			r.Containers[1].Runtime = ""
			r.Packages[0].Version = ""
		}, 1, 1, "2 entries skipped by the hub: container 1: runtime"},
		{"long label cleared", func(r *agentwire.Report) { r.Containers[0].VersionLabel = over }, 2, 2, ""},
		{"long repo digest cleared", func(r *agentwire.Report) { r.Containers[0].RepoDigests = []string{over} }, 2, 2,
			""},
		{"long host fields cut", func(r *agentwire.Report) {
			r.AgentVersion, r.Host.Hostname, r.Host.OSID, r.Host.OSVersion, r.Host.Arch = over, over, over, over, over
			r.Errors = []string{over}
		}, 2, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSvcEnv(t, testWatchlist)
			h := e.host(t, "web1")
			rep := report([]agentwire.Container{ctr("proxy", "litellm:1.98.4"), ctr("web", "php:8.3.30")},
				[]agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4"},
					{Ecosystem: "PyPI", Name: "requests", Version: "2.32.0"}})
			tc.mod(&rep)
			e.ingest(t, h, rep)
			ims := e.images(t)
			pkgs, err := e.st.HostPackages(ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(ims) != tc.wantImages || len(pkgs) != tc.wantPackages {
				t.Errorf("stored %d images, %d packages, want %d, %d", len(ims), len(pkgs), tc.wantImages,
					tc.wantPackages)
			}
			for _, im := range ims {
				if long(im.VersionLabel, im.Digest) {
					t.Errorf("over-long field stored: %+v", im)
				}
			}
			got, _, err := e.st.HostByName(ctx, "web1")
			if err != nil {
				t.Fatal(err)
			}
			if long(got.AgentVersion, got.ReportedName, got.OSID, got.OSVersion, got.Arch) ||
				len(got.CollectError) > maxCollectErr {
				t.Errorf("host fields not cut: %+v", got)
			}
			if tc.wantNote == "" && strings.Contains(got.CollectError, "skipped") ||
				!strings.Contains(got.CollectError, tc.wantNote) {
				t.Errorf("collect error = %q, want it to mention %q", got.CollectError, tc.wantNote)
			}
		})
	}
}

func TestCollectError_noteKeptWhole(t *testing.T) {
	errs := []string{strings.Repeat("a", 500), strings.Repeat("b", 500), strings.Repeat("c", 500)}
	got := collectError(errs, skipped{n: 3, first: "package 7: empty ecosystem, name or version"})
	if len(got) > maxCollectErr || !strings.HasPrefix(got, "aaa") ||
		!strings.HasSuffix(got, "; 3 entries skipped by the hub: package 7: empty ecosystem, name or version") {
		t.Errorf("collectError = %q (%d bytes)", got, len(got))
	}
	if got := collectError(nil, skipped{}); got != "" {
		t.Errorf("collectError(nothing) = %q", got)
	}
}

func TestIngest_failedSockets(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	pod := ctr("db", "php:8.3.30")
	pod.Runtime, pod.Socket = "podman", "/run/podman.sock"
	e.ingest(t, h, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4"), pod}, nil))

	// podman fails for longer than GoneAfter: its container stays, docker's absent one goes.
	e.now = e.now.Add(GoneAfter + time.Minute)
	rep := report([]agentwire.Container{}, nil)
	rep.FailedSockets = []string{"/run/podman.sock", strings.Repeat("x", maxString+1)}
	e.ingest(t, h, rep)
	ims := e.images(t)
	if len(ims) != 1 || ims[0].Container != "db" {
		t.Errorf("images = %+v, want only the failed socket's", ims)
	}

	// Past the drop age the failed socket's container goes too.
	e.now = e.now.Add(dropAfter)
	e.ingest(t, h, rep)
	if ims := e.images(t); len(ims) != 0 {
		t.Errorf("images past the drop age = %+v", ims)
	}
}

func TestMapReport_failedSocketsCapped(t *testing.T) {
	svc := New(Options{Mapper: NewMapper(testWatchlist)})
	rep := report(nil, nil)
	for i := range maxFailedSockets + 10 {
		rep.FailedSockets = append(rep.FailedSockets, "/run/s"+strconv.Itoa(i))
	}
	if got := svc.mapReport(rep, nil).KeepSockets; len(got) != maxFailedSockets || got[0] != "/run/s0" {
		t.Errorf("keep sockets = %d, first %q", len(got), got[0])
	}
}

func TestIngest_invalid(t *testing.T) {
	many := func(n int) []agentwire.Package {
		ps := make([]agentwire.Package, n)
		for i := range ps {
			ps[i] = agentwire.Package{Ecosystem: "PyPI", Name: "p", Version: "1"}
		}
		return ps
	}
	for _, tc := range []struct {
		name string
		mod  func(*agentwire.Report)
	}{
		{"schema", func(r *agentwire.Report) { r.Schema = 2 }},
		{"too many containers", func(r *agentwire.Report) {
			r.Containers = make([]agentwire.Container, maxContainers+1)
		}},
		{"too many packages", func(r *agentwire.Report) { r.Packages = many(maxPackages + 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSvcEnv(t, testWatchlist)
			h := e.host(t, "web1")
			rep := report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")},
				[]agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4"}})
			tc.mod(&rep)
			err := e.svc.Ingest(ctx, h, rep)
			var inv *InvalidError
			if !errors.As(err, &inv) || inv.Error() == "" {
				t.Fatalf("Ingest = %v, want an InvalidError", err)
			}
			if ims := e.images(t); len(ims) != 0 || e.changes != 0 {
				t.Errorf("a refused report stored %+v, changes %d", ims, e.changes)
			}
		})
	}
}

func TestIngest_limitsAccepted(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	rep := report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")}, nil)
	rep.Containers[0].Image = strings.Repeat("a", maxString)
	rep.Containers[0].Runtime = "podman"
	rep.Errors = []string{strings.Repeat("é", 250), strings.Repeat("é", 250), strings.Repeat("é", 250)}
	e.ingest(t, h, rep)
	got, _, err := e.st.HostByName(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got.CollectError); n > maxCollectErr || n < maxCollectErr-1 || !strings.HasSuffix(got.CollectError, "é") {
		t.Errorf("collect error = %d bytes, want cut to %d on a rune boundary", n, maxCollectErr)
	}
}

func TestIngest_kicks(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	a, b := e.host(t, "a"), e.host(t, "b")
	rep := report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")}, nil)
	e.ingest(t, a, rep)
	if len(e.kicks) != 1 || !e.kicks[0] {
		t.Fatalf("first version kicks = %v, want [true]", e.kicks)
	}
	e.ingest(t, b, rep)
	if len(e.kicks) != 1 {
		t.Errorf("same version on a second host kicked: %v", e.kicks)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 || rvs[0].Hosts != 2 {
		t.Errorf("running = %+v", rvs)
	}
	e.ingest(t, b, report([]agentwire.Container{ctr("proxy", "litellm:1.99.0")}, nil))
	if len(e.kicks) != 2 || e.kicks[1] {
		t.Errorf("second version kicks = %v, want a fast kick", e.kicks)
	}
	if e.changes != 3 {
		t.Errorf("changes = %d, want one per report", e.changes)
	}
}

func TestRemap(t *testing.T) {
	before := watch.Watchlist{Products: []watch.Product{
		{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm"},
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, Images: []string{"**/php"}},
	}}
	e := newSvcEnv(t, before)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4"), ctr("web", "ghcr.io/acme/php:8.3.30"),
		ctr("bare", digest)}, []agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4"}}))
	if rvs := e.running(t, "php"); len(rvs) != 1 {
		t.Fatalf("php running = %+v", rvs)
	}
	e.kicks = nil

	if err := e.st.SyncWatchlist(ctx, testWatchlist, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(testWatchlist)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	byName := map[string]store.HostImage{}
	for _, im := range e.images(t) {
		byName[im.Container] = im
	}
	if im := byName["proxy"]; im.ProductID != "litellm" || im.Version != "1.98.4" {
		t.Errorf("proxy = %+v", im)
	}
	if im := byName["web"]; im.ProductID != "" || im.Version != "" {
		t.Errorf("web (pattern gone) = %+v", im)
	}
	if rvs := e.running(t, "php"); len(rvs) != 1 || rvs[0].Source != store.SourceFile {
		t.Errorf("php running = %+v", rvs)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 || rvs[0].Hosts != 1 {
		t.Errorf("litellm running = %+v", rvs)
	}
	// php's agent version went; litellm already ran 1.98.4 through its package, so no product is new.
	if len(e.kicks) != 1 || e.kicks[0] {
		t.Errorf("kicks = %v, want one fast kick", e.kicks)
	}

	// Nothing to change: no write, no event.
	changes := e.changes
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if e.changes != changes {
		t.Errorf("an idle remap published a change")
	}
}

func TestVersionEnv_cleaned(t *testing.T) {
	in := map[string]string{
		"NGINX_VERSION":                      "1.31.10",
		"njs_version":                        "0.9.1",
		"PATH_VERSION_X":                     "1.0.0",
		"EMPTY_VERSION":                      "",
		"LONG_VERSION":                       strings.Repeat("1", 65),
		strings.Repeat("A", 57) + "_VERSION": "1.0.0",
		"_VERSION":                           "1.0.0",
	}
	got := versionEnv(in)
	if len(got) != 1 || got["NGINX_VERSION"] != "1.31.10" {
		t.Errorf("versionEnv = %v, want NGINX_VERSION alone", got)
	}
	if versionEnv(map[string]string{"x": "1"}) != nil || versionEnv(nil) != nil {
		t.Error("nothing left: want nil")
	}
	// At most maxEnvVars are kept, the first by name.
	many := map[string]string{}
	for i := range maxEnvVars + 4 {
		many[fmt.Sprintf("V%02d_VERSION", i)] = "1.0.0"
	}
	got = versionEnv(many)
	if len(got) != maxEnvVars || got["V00_VERSION"] == "" || got[fmt.Sprintf("V%02d_VERSION", maxEnvVars-1)] == "" {
		t.Errorf("versionEnv kept %d: %v", len(got), got)
	}
	if _, ok := got[fmt.Sprintf("V%02d_VERSION", maxEnvVars)]; ok {
		t.Errorf("versionEnv kept a name past the first %d", maxEnvVars)
	}
}

var nginxWatchlist = watch.Watchlist{Products: []watch.Product{
	{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx", VersionEnv: "NGINX_VERSION",
		Images: []string{"**/nginx"}},
}}

func TestIngest_versionFromEnv(t *testing.T) {
	e := newSvcEnv(t, nginxWatchlist)
	h := e.host(t, "web1")
	web := ctr("web", "nginx:latest")
	web.VersionEnv = map[string]string{"NGINX_VERSION": "1.31.10", "bad": "x"}
	e.ingest(t, h, report([]agentwire.Container{web, ctr("old", "nginx:1.31.9")}, nil))
	byName := map[string]store.HostImage{}
	for _, im := range e.images(t) {
		byName[im.Container] = im
	}
	if im := byName["web"]; im.ProductID != "nginx" || im.Version != "1.31.10" || im.VersionSource != SourceEnv ||
		len(im.VersionEnv) != 1 || im.VersionEnv["NGINX_VERSION"] != "1.31.10" {
		t.Errorf("web = %+v", im)
	}
	if im := byName["old"]; im.Version != "1.31.9" || im.VersionSource != SourceTag || im.VersionEnv != nil {
		t.Errorf("old = %+v", im)
	}
	rvs := e.running(t, "nginx")
	if len(rvs) != 2 {
		t.Errorf("nginx running = %+v", rvs)
	}
}

// A report without variables keeps the stored ones, and the version from them, while the image id is unchanged.
func TestIngest_keepsVersionEnvOfSameImage(t *testing.T) {
	e := newSvcEnv(t, nginxWatchlist)
	h := e.host(t, "web1")
	web := ctr("web", "nginx:latest")
	web.VersionEnv = map[string]string{"NGINX_VERSION": "1.31.10"}
	e.ingest(t, h, report([]agentwire.Container{web}, nil))
	if im := e.images(t)[0]; im.Version != "1.31.10" || im.VersionSource != SourceEnv {
		t.Fatalf("with variables = %+v", im)
	}

	web.VersionEnv = nil
	e.ingest(t, h, report([]agentwire.Container{web}, nil))
	if im := e.images(t)[0]; im.Version != "1.31.10" || im.VersionSource != SourceEnv ||
		im.VersionEnv["NGINX_VERSION"] != "1.31.10" {
		t.Errorf("same image without variables = %+v, want them kept", im)
	}
	if rvs := e.running(t, "nginx"); len(rvs) != 1 || rvs[0].Version != "1.31.10" {
		t.Errorf("nginx running = %+v", rvs)
	}

	web.ImageID = "sha256:img-web-new"
	e.ingest(t, h, report([]agentwire.Container{web}, nil))
	if im := e.images(t)[0]; im.Version != "" || im.VersionSource != "" || im.VersionEnv != nil {
		t.Errorf("new image without variables = %+v, want them cleared", im)
	}
	if rvs := e.running(t, "nginx"); len(rvs) != 0 {
		t.Errorf("nginx running = %+v, want none", rvs)
	}
}

// A restart remaps from the stored variables: the env-derived version survives, and one appears once the watchlist
// names the variable.
func TestRemap_versionFromStoredEnv(t *testing.T) {
	plain := watch.Watchlist{Products: []watch.Product{{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub,
		Repo: "nginx/nginx", Images: []string{"**/nginx"}}}}
	e := newSvcEnv(t, plain)
	h := e.host(t, "web1")
	web := ctr("web", "nginx:latest")
	web.VersionEnv = map[string]string{"NGINX_VERSION": "1.31.10"}
	e.ingest(t, h, report([]agentwire.Container{web}, nil))
	if im := e.images(t)[0]; im.ProductID != "nginx" || im.Version != "" || im.VersionSource != "" {
		t.Fatalf("without version_env = %+v", im)
	}

	if err := e.st.SyncWatchlist(ctx, nginxWatchlist, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(nginxWatchlist)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if im := e.images(t)[0]; im.Version != "1.31.10" || im.VersionSource != SourceEnv {
		t.Errorf("after remap = %+v", im)
	}
	if rvs := e.running(t, "nginx"); len(rvs) != 1 || rvs[0].Version != "1.31.10" || rvs[0].Source != store.SourceAgent {
		t.Errorf("nginx running = %+v", rvs)
	}

	// Another restart with the same watchlist keeps it, without a write.
	changes := e.changes
	e.svc = e.service(nginxWatchlist)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if im := e.images(t)[0]; im.Version != "1.31.10" || im.VersionSource != SourceEnv || e.changes != changes {
		t.Errorf("second remap = %+v, changes %d → %d", im, changes, e.changes)
	}
}

func TestRemap_firstVersionKicksFull(t *testing.T) {
	bare := watch.Watchlist{Products: []watch.Product{{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI,
		Package: "litellm"}}}
	e := newSvcEnv(t, bare)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")}, nil))
	if len(e.kicks) != 0 {
		t.Fatalf("kicks = %v", e.kicks)
	}
	wl := watch.Watchlist{Products: []watch.Product{testWatchlist.Products[0]}}
	if err := e.st.SyncWatchlist(ctx, wl, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(wl)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.kicks) != 1 || !e.kicks[0] {
		t.Errorf("kicks = %v, want [true]", e.kicks)
	}
}

func TestRun_sweepDropsSilentHost(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	a, b := e.host(t, "a"), e.host(t, "b")
	e.ingest(t, a, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")}, nil))
	e.now = e.now.Add(dropAfter / 2)
	e.ingest(t, b, report([]agentwire.Container{ctr("proxy", "litellm:1.99.0")}, nil))
	e.kicks, e.changes = nil, 0

	e.svc.sweep(ctx)
	if len(e.kicks) != 0 || e.changes != 0 {
		t.Fatalf("a sweep with nothing to drop: kicks %v, changes %d", e.kicks, e.changes)
	}

	e.now = e.now.Add(dropAfter/2 + time.Minute)
	rctx, cancel := context.WithCancel(ctx)
	kicked := make(chan bool, 1)
	e.svc.o.Kick = func(full bool) { kicked <- full }
	done := make(chan error, 1)
	go func() { done <- e.svc.Run(rctx) }()
	if full := waittest.Recv(t, "the kick of Run's first sweep", kicked); full {
		t.Error("sweep kicked a full pass")
	}
	cancel()
	if err := waittest.Recv(t, "Run returning", done); err != nil {
		t.Errorf("Run = %v", err)
	}
	rvs := e.running(t, "litellm")
	if len(rvs) != 1 || rvs[0].Version != "1.99.0" {
		t.Errorf("running after the sweep = %+v, want only the live host's version", rvs)
	}
}

// lineWriter sends every write (a slog text handler's is one line) on the channel.
type lineWriter chan string

func (w lineWriter) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

func TestRun_logsErrors(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	logged := make(lineWriter, 8)
	e.svc.o.Log = slog.New(slog.NewTextHandler(logged, nil))
	_ = e.st.Close()
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.svc.Run(rctx) }()
	for _, want := range []string{"delete orphan image versions", "recompute agent versions"} {
		line := waittest.Recv(t, "the log line "+strconv.Quote(want), logged)
		if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, want) {
			t.Errorf("logged %q, want the error %q", line, want)
		}
	}
	cancel()
	if err := waittest.Recv(t, "Run returning", done); err != nil {
		t.Errorf("Run = %v", err)
	}
}

func TestIngest_digestOfMatchingRepoDigest(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	other := "sha256:" + strings.Repeat("f", 64)
	bare := ctr("proxy", digest)
	bare.RepoDigests = []string{"mirror.local/cache/app@" + other, "ghcr.io/org/litellm@" + digest}
	bare.VersionLabel = "1.98.4"
	unmatched := ctr("cache", other)
	unmatched.RepoDigests = []string{"mirror.local/cache/app@" + other, "registry.local/x@" + digest}
	e.ingest(t, h, report([]agentwire.Container{bare, unmatched}, nil))
	ims := e.images(t)
	if len(ims) != 2 {
		t.Fatalf("images = %+v", ims)
	}
	cache, proxy := ims[0], ims[1]
	if proxy.ProductID != "litellm" || proxy.Version != "1.98.4" || proxy.Digest != digest {
		t.Errorf("proxy = %+v, want litellm with the matching repo digest's digest", proxy)
	}
	if cache.ProductID != "" || cache.Digest != other {
		t.Errorf("cache = %+v, want unassigned with the first repo digest's digest", cache)
	}
}

func TestSweep_noticesRemovedHost(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")}, nil))
	e.kicks, e.changes = nil, 0
	if err := e.st.DeleteHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	e.svc.sweep(ctx)
	if len(e.kicks) != 1 || e.kicks[0] || e.changes != 1 {
		t.Errorf("sweep after rm: kicks %v, changes %d, want one fast kick and one change", e.kicks, e.changes)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 0 {
		t.Errorf("running after rm = %+v", rvs)
	}
}

// alsoServiceWatchlist has wordpress already running from the watchlist, so only php can be a product's first version.
var alsoServiceWatchlist = watch.Watchlist{Products: []watch.Product{
	{ID: "wordpress", Name: "WordPress", Kind: watch.KindWordPress, Running: []string{"7.1.5"},
		Images: []string{"**/wordpress"}},
	{ID: "php", Name: "PHP", Kind: watch.KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress", "**/php"}},
}}

func wordpressCtr(name, tag string) agentwire.Container {
	c := ctr(name, "wordpress:"+tag)
	c.VersionEnv = map[string]string{"PHP_VERSION": "8.3.37"}
	return c
}

func agentVersions(t *testing.T, e *svcEnv, id string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, rv := range e.running(t, id) {
		if rv.Source == store.SourceAgent {
			out[rv.Version] = rv.Hosts
		}
	}
	return out
}

func TestIngest_secondaryProduct(t *testing.T) {
	e := newSvcEnv(t, alsoServiceWatchlist)
	web1 := e.host(t, "web1")
	e.ingest(t, web1, report([]agentwire.Container{wordpressCtr("wp", "7.1.5-php8.3-apache")}, nil))

	ims := e.images(t)
	want := []store.HostImageProduct{{ProductID: "php", Version: "8.3.37", VersionSource: SourceEnv}}
	if len(ims) != 1 || ims[0].ProductID != "wordpress" || ims[0].Version != "7.1.5" || !slices.Equal(ims[0].Extra, want) {
		t.Fatalf("images = %+v", ims)
	}
	if len(e.kicks) != 1 || !e.kicks[0] {
		t.Errorf("kicks = %v, want one full kick for php's first version", e.kicks)
	}
	if got := agentVersions(t, e, "php"); !maps.Equal(got, map[string]int{"8.3.37": 1}) {
		t.Errorf("php agent versions = %v", got)
	}
	if got := agentVersions(t, e, "wordpress"); !maps.Equal(got, map[string]int{"7.1.5": 1}) {
		t.Errorf("wordpress agent versions = %v", got)
	}

	e.kicks = nil
	web2 := e.host(t, "web2")
	e.ingest(t, web2, report([]agentwire.Container{wordpressCtr("wp", "7.1.5")}, nil))
	if got := agentVersions(t, e, "php"); !maps.Equal(got, map[string]int{"8.3.37": 2}) {
		t.Errorf("php agent versions after two hosts = %v", got)
	}
	if len(e.kicks) != 0 {
		t.Errorf("kicks = %v, want none: no version appeared", e.kicks)
	}
}

func TestRemap_secondaryFollowsWatchlist(t *testing.T) {
	e := newSvcEnv(t, alsoServiceWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{wordpressCtr("wp", "7.1.5")}, nil))

	// php no longer lists the wordpress image: the product stays, its rows must go by the remap.
	phpOnly := watch.Watchlist{Products: []watch.Product{alsoServiceWatchlist.Products[0],
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/php"}}}}
	if err := e.st.SyncWatchlist(ctx, phpOnly, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(phpOnly)
	e.kicks = nil
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "wordpress" || ims[0].Extra != nil {
		t.Errorf("images after remap = %+v", ims)
	}
	if got := agentVersions(t, e, "php"); len(got) != 0 {
		t.Errorf("php agent versions after remap = %v", got)
	}
	if len(e.kicks) != 1 || e.kicks[0] {
		t.Errorf("kicks = %v, want one fast kick for the version that went", e.kicks)
	}

	// Back: the remap brings the secondary back as php's first version again.
	if err := e.st.SyncWatchlist(ctx, alsoServiceWatchlist, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(alsoServiceWatchlist)
	e.kicks = nil
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if got := agentVersions(t, e, "php"); !maps.Equal(got, map[string]int{"8.3.37": 1}) {
		t.Errorf("php agent versions after the second remap = %v", got)
	}
	if len(e.kicks) != 1 || !e.kicks[0] {
		t.Errorf("kicks = %v, want a full kick for php's first version", e.kicks)
	}
	// Nothing changed: a further remap stores nothing.
	e.kicks = nil
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.kicks) != 0 {
		t.Errorf("idle remap kicked %v", e.kicks)
	}
}

func TestRemap_removedProductDropsSecondary(t *testing.T) {
	e := newSvcEnv(t, alsoServiceWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{wordpressCtr("wp", "7.1.5")}, nil))
	noPHP := watch.Watchlist{Products: alsoServiceWatchlist.Products[:1]}
	if err := e.st.SyncWatchlist(ctx, noPHP, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(noPHP)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].Extra != nil {
		t.Errorf("images = %+v", ims)
	}
}
