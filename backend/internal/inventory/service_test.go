package inventory

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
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
	if _, err := st.SyncWatchlist(ctx, wl, e.now); err != nil {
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
	if rvs := e.running(t, "litellm"); len(rvs) != 0 || len(e.kicks) != 0 {
		t.Errorf("litellm running = %+v, kicks %v", rvs, e.kicks)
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
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	rep := report([]agentwire.Container{ctr("proxy", "litellm:1.98.4"), ctr("web", "php:8.3.30")},
		[]agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4"},
			{Ecosystem: "PyPI", Name: "requests", Version: "2.32.0"}})
	rep.Containers[1].Runtime = ""
	rep.Packages[0].Version = ""
	rep.Containers[0].VersionLabel = over
	rep.AgentVersion, rep.Host.Hostname, rep.Host.OSID, rep.Host.OSVersion, rep.Host.Arch = over, over, over, over, over
	rep.Errors = []string{over}
	e.ingest(t, h, rep)
	ims := e.images(t)
	pkgs, err := e.st.HostPackages(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ims) != 1 || len(pkgs) != 1 || long(ims[0].VersionLabel) {
		t.Errorf("stored images %+v, %d packages; want the valid one of each, over-long label cleared", ims, len(pkgs))
	}
	got, _, err := e.st.HostByName(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if long(got.AgentVersion, got.ReportedName, got.OSID, got.OSVersion, got.Arch) ||
		len(got.CollectError) > maxCollectErr || !strings.Contains(got.CollectError, "2 entries skipped by the hub") {
		t.Errorf("host = %+v, want fields cut and the skip noted", got)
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

func TestIngest_invalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*agentwire.Report)
	}{
		{"schema", func(r *agentwire.Report) { r.Schema = 2 }},
		{"too many containers", func(r *agentwire.Report) {
			r.Containers = make([]agentwire.Container, maxContainers+1)
		}},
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

	if _, err := e.st.SyncWatchlist(ctx, testWatchlist, e.now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetManualRunning(ctx, "php", "", "8.3.30", e.now); err != nil {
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
	if rvs := e.running(t, "php"); len(rvs) != 1 || rvs[0].Source != store.SourceManual {
		t.Errorf("php running = %+v", rvs)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 || rvs[0].Hosts != 1 {
		t.Errorf("litellm running = %+v", rvs)
	}
	// php's agent version went; litellm already ran 1.98.4 through its package, so no product is new.
	if len(e.kicks) != 1 || e.kicks[0] {
		t.Errorf("kicks = %v, want one fast kick", e.kicks)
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
	web.VersionEnv = map[string]string{"NGINX_VERSION": "1.31.10", "njs_version": "0.9.1",
		"LONG_VERSION": strings.Repeat("1", 65)}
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

func TestRun_sweepDropsSilentHost(t *testing.T) {
	e := newSvcEnv(t, testWatchlist)
	a, b := e.host(t, "a"), e.host(t, "b")
	e.ingest(t, a, report([]agentwire.Container{ctr("proxy", "litellm:1.98.4")}, nil))
	e.now = e.now.Add(dropAfter / 2)
	e.ingest(t, b, report([]agentwire.Container{ctr("proxy", "litellm:1.99.0")}, nil))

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
}

func TestRemap_secondaryFollowsWatchlist(t *testing.T) {
	e := newSvcEnv(t, alsoServiceWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{wordpressCtr("wp", "7.1.5")}, nil))

	// php no longer lists the wordpress image: the product stays, its rows must go by the remap.
	phpOnly := watch.Watchlist{Products: []watch.Product{alsoServiceWatchlist.Products[0],
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/php"}}}}
	if _, err := e.st.SyncWatchlist(ctx, phpOnly, e.now); err != nil {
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
}

var ownWatchlist = watch.Watchlist{Products: testWatchlist.Products, OwnImages: []string{"ghcr.io/trick77/*"}}

// product is the stored product id; false when there is none.
func (e *svcEnv) product(t *testing.T, id string) (store.Product, bool) {
	t.Helper()
	ps, err := e.st.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.ID == id {
			return p, true
		}
	}
	return store.Product{}, false
}

func (e *svcEnv) productCount(t *testing.T) int {
	t.Helper()
	ps, err := e.st.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return len(ps)
}

func TestIngest_ownImageBecomesProduct(t *testing.T) {
	e := newSvcEnv(t, ownWatchlist)
	h := e.host(t, "web1")
	before := e.productCount(t)
	e.ingest(t, h, report([]agentwire.Container{ctr("radar", "ghcr.io/trick77/radar:1.4.2")}, nil))

	p, ok := e.product(t, "trick77-radar")
	if !ok || p.Kind != store.KindImage || p.Origin != store.OriginImage || p.Image != "ghcr.io/trick77/radar" ||
		p.Name != "radar" {
		t.Fatalf("product = %+v, %v", p, ok)
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "trick77-radar" || ims[0].Version != "1.4.2" ||
		ims[0].VersionSource != SourceTag {
		t.Errorf("images = %+v", ims)
	}
	if rvs := e.running(t, "trick77-radar"); len(rvs) != 1 || rvs[0].Version != "1.4.2" ||
		rvs[0].Source != store.SourceAgent {
		t.Errorf("running = %+v", rvs)
	}
	if len(e.kicks) != 1 || !e.kicks[0] {
		t.Errorf("kicks = %v, want one full kick", e.kicks)
	}

	// The label wins over the tag; a second report creates nothing new.
	c := ctr("radar", "ghcr.io/trick77/radar:1.4.2")
	c.VersionLabel = "1.4.3"
	e.ingest(t, h, report([]agentwire.Container{c}, nil))
	if n := e.productCount(t); n != before+1 {
		t.Errorf("products = %d, want %d", n, before+1)
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].Version != "1.4.3" || ims[0].VersionSource != SourceLabel {
		t.Errorf("images after the label = %+v", ims)
	}
}

func TestIngest_ownImageListedByWatchlistProduct(t *testing.T) {
	wl := watch.Watchlist{Products: []watch.Product{{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI,
		Package: "litellm", Images: []string{"**/litellm"}}}, OwnImages: []string{"ghcr.io/trick77/*"}}
	e := newSvcEnv(t, wl)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("proxy", "ghcr.io/trick77/litellm:1.98.4")}, nil))
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "litellm" || ims[0].Version != "1.98.4" {
		t.Errorf("images = %+v", ims)
	}
	if _, ok := e.product(t, "trick77-litellm"); ok {
		t.Error("an image product for a watchlist product's image")
	}
}

func TestIngest_ownImageIDTaken(t *testing.T) {
	wl := watch.Watchlist{Products: []watch.Product{{ID: "trick77-radar", Name: "Taken", Kind: watch.KindPyPI,
		Package: "taken", Images: []string{"**/nothing"}}}, OwnImages: []string{"ghcr.io/trick77/*"}}
	e := newSvcEnv(t, wl)
	var buf strings.Builder
	e.svc.o.Log = slog.New(slog.NewTextHandler(&buf, nil))
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("radar", "ghcr.io/trick77/radar:1.4.2"),
		ctr("radar2", "ghcr.io/trick77/radar:1.4.2")}, nil))
	for _, im := range e.images(t) {
		if im.ProductID != "" || im.Version != "" {
			t.Errorf("image = %+v, want unassigned", im)
		}
	}
	if p, ok := e.product(t, "trick77-radar"); !ok || p.Origin != store.OriginFile || p.Name != "Taken" ||
		p.Image != "" {
		t.Errorf("product = %+v, %v", p, ok)
	}
	if n := strings.Count(buf.String(), "product id taken"); n != 1 {
		t.Errorf("log lines = %d, want 1:\n%s", n, buf.String())
	}
}

func TestIngest_notOwnImageUnassigned(t *testing.T) {
	e := newSvcEnv(t, ownWatchlist)
	h := e.host(t, "web1")
	before := e.productCount(t)
	e.ingest(t, h, report([]agentwire.Container{ctr("x", "ghcr.io/someone/radar:1.4.2")}, nil))
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "" {
		t.Errorf("images = %+v", ims)
	}
	if n := e.productCount(t); n != before {
		t.Errorf("products = %d, want %d", n, before)
	}
}

func TestRemap_ownImages(t *testing.T) {
	// Stored before own_images was set: unassigned.
	e := newSvcEnv(t, testWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{ctr("radar", "ghcr.io/trick77/radar:1.4.2")}, nil))
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "" {
		t.Fatalf("images = %+v", ims)
	}

	// own_images added: the remap creates the product and assigns the image.
	e.svc = e.service(ownWatchlist)
	e.kicks = nil
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.product(t, "trick77-radar"); !ok {
		t.Fatal("no image product after remap")
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "trick77-radar" || ims[0].Version != "1.4.2" {
		t.Errorf("images after remap = %+v", ims)
	}
	if len(e.kicks) != 1 || !e.kicks[0] {
		t.Errorf("kicks = %v, want one full kick", e.kicks)
	}

	// A restart with the same watchlist keeps product, version and assignment.
	e.svc = e.service(ownWatchlist)
	e.kicks = nil
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "trick77-radar" || ims[0].Version != "1.4.2" {
		t.Errorf("images after restart = %+v", ims)
	}
	if rvs := e.running(t, "trick77-radar"); len(rvs) != 1 || rvs[0].Version != "1.4.2" {
		t.Errorf("running after restart = %+v", rvs)
	}
	if len(e.kicks) != 0 {
		t.Errorf("kicks = %v after an unchanged remap", e.kicks)
	}

	// own_images removed: the product is deleted at start, the remap leaves the image unassigned.
	if _, err := e.st.DeleteUncoveredImageProducts(ctx, testWatchlist.OwnImage); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service(testWatchlist)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if ims := e.images(t); len(ims) != 1 || ims[0].ProductID != "" {
		t.Errorf("images after own_images went = %+v", ims)
	}
	if _, ok := e.product(t, "trick77-radar"); ok {
		t.Error("image product still there")
	}
}
