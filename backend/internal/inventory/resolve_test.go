package inventory

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/agentwire"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

const liteRepo = "ghcr.io/berriai/litellm"

var resolveWatchlist = watch.Watchlist{Products: []watch.Product{
	{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm", Images: []string{"**/litellm"}},
	{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx", VersionEnv: "NGINX_VERSION",
		Images: []string{"**/nginx"}},
	{ID: "java", Name: "Java", Kind: watch.KindJDK, Major: 25, Distribution: "temurin",
		Images: []string{"**/eclipse-temurin"}},
}}

type resolveCall struct{ repository, digest string }

// fakeResolver answers every lookup with version and err and records the calls.
type fakeResolver struct {
	mu      sync.Mutex
	version string
	err     error
	calls   []resolveCall
	called  chan struct{} // gets a value per call when set
}

func (f *fakeResolver) Resolve(_ context.Context, repository, digest string, valid func(string) (string, bool),
	less func(a, b string) bool) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, resolveCall{repository, digest})
	version, err := f.version, f.err
	f.mu.Unlock()
	if f.called != nil {
		f.called <- struct{}{}
	}
	if valid == nil || less == nil {
		return "", errors.New("no rule")
	}
	return version, err
}

func (f *fakeResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// resolveEnv is a svcEnv whose service has a fake resolver and logs into a buffer.
func resolveEnv(t *testing.T, version string, err error) (*svcEnv, *fakeResolver, *bytes.Buffer) {
	t.Helper()
	e := newSvcEnv(t, resolveWatchlist)
	r := &fakeResolver{version: version, err: err}
	var buf bytes.Buffer
	e.svc.o.Resolver = r
	e.svc.o.Log = slog.New(slog.NewTextHandler(&buf, nil))
	return e, r, &buf
}

// latest is a container running image with a repo digest of its own repository.
func latest(name, image, repo string) agentwire.Container {
	c := ctr(name, image)
	c.RepoDigests = []string{repo + "@" + digest}
	return c
}

func onlyImage(t *testing.T, e *svcEnv, hostID int64) store.HostImage {
	t.Helper()
	ims, err := e.st.HostImages(ctx, hostID)
	if err != nil || len(ims) != 1 {
		t.Fatalf("images = %+v, %v", ims, err)
	}
	return ims[0]
}

func TestResolve_hitSetsVersionAndSecondHostNeedsNoCall(t *testing.T) {
	e, r, _ := resolveEnv(t, "1.98.4", nil)
	web1 := e.host(t, "web1")
	e.ingest(t, web1, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	if im := onlyImage(t, e, web1.ID); im.ProductID != "litellm" || im.Version != "" || im.Digest != digest {
		t.Fatalf("before the lookup: %+v", im)
	}
	pending, err := e.svc.pendingDigests(ctx)
	if err != nil || len(pending) != 1 || pending[0] != (pendingDigest{liteRepo, digest, "litellm"}) {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	e.kicks, e.changes = nil, 0

	e.svc.resolvePass(ctx)
	if r.count() != 1 || r.calls[0] != (resolveCall{liteRepo, digest}) {
		t.Fatalf("calls = %+v", r.calls)
	}
	if im := onlyImage(t, e, web1.ID); im.Version != "1.98.4" || im.VersionSource != SourceDigest {
		t.Errorf("after the hit: %+v", im)
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 || rvs[0].Version != "1.98.4" || rvs[0].Source != store.SourceAgent {
		t.Errorf("running = %+v", rvs)
	}
	if len(e.kicks) != 1 || !e.kicks[0] || e.changes != 1 {
		t.Errorf("kicks = %v, changes = %d, want one full kick", e.kicks, e.changes)
	}

	web2 := e.host(t, "web2")
	e.ingest(t, web2, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	if im := onlyImage(t, e, web2.ID); im.Version != "1.98.4" || im.VersionSource != SourceDigest {
		t.Errorf("second host: %+v", im)
	}
	e.svc.resolvePass(ctx)
	if r.count() != 1 {
		t.Errorf("calls = %d, want the stored hit used", r.count())
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 || rvs[0].Hosts != 2 {
		t.Errorf("running = %+v, want two hosts", rvs)
	}

	// A restart's remap keeps the digest's version.
	e.svc = e.service(resolveWatchlist)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	for _, im := range e.images(t) {
		if im.Version != "1.98.4" || im.VersionSource != SourceDigest {
			t.Errorf("after remap: %+v", im)
		}
	}
	if rvs := e.running(t, "litellm"); len(rvs) != 1 || rvs[0].Version != "1.98.4" {
		t.Errorf("running after remap = %+v", rvs)
	}
}

func TestResolve_missRetriedAfterSixHours(t *testing.T) {
	e, r, _ := resolveEnv(t, "", nil)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	e.svc.resolvePass(ctx)
	iv, ok, err := e.st.ImageVersionOf(ctx, liteRepo, digest)
	if err != nil || !ok || iv.Version != "" || !iv.CheckedAt.Equal(e.now) {
		t.Fatalf("miss = %+v, %v, %v", iv, ok, err)
	}
	e.svc.resolvePass(ctx)
	e.now = e.now.Add(resolveRetry - time.Minute)
	e.svc.resolvePass(ctx)
	if r.count() != 1 {
		t.Fatalf("calls = %d before the retry is due, want 1", r.count())
	}
	e.now = e.now.Add(2 * time.Minute)
	e.svc.resolvePass(ctx)
	if r.count() != 2 {
		t.Errorf("calls = %d after the retry is due, want 2", r.count())
	}
	if im := onlyImage(t, e, h.ID); im.Version != "" {
		t.Errorf("image after misses = %+v", im)
	}
}

func TestResolve_errorStoredAsMissAndWarned(t *testing.T) {
	e, r, logs := resolveEnv(t, "", errors.New("registry ghcr.io: berriai/litellm: rate limited (status 429)"))
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	e.svc.resolvePass(ctx)
	if iv, ok, err := e.st.ImageVersionOf(ctx, liteRepo, digest); err != nil || !ok || iv.Version != "" {
		t.Fatalf("after the error = %+v, %v, %v; want a stored miss", iv, ok, err)
	}
	out := logs.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "registry=ghcr.io") ||
		!strings.Contains(out, "repository="+liteRepo) || !strings.Contains(out, "429") {
		t.Errorf("log = %q", out)
	}
	e.svc.resolvePass(ctx)
	if r.count() != 1 {
		t.Errorf("calls = %d, want the failure to stand for resolveRetry", r.count())
	}
}

func TestResolve_onlyImagesWithoutAnotherVersion(t *testing.T) {
	e, r, _ := resolveEnv(t, "9.9.9", nil)
	h := e.host(t, "web1")
	withEnv := latest("web", "nginx:latest", "nginx")
	withEnv.VersionEnv = map[string]string{"NGINX_VERSION": "1.27.3"}
	local := ctr("built", "ghcr.io/me/litellm:latest") // built locally: no repo digest
	e.ingest(t, h, report([]agentwire.Container{
		latest("cache", "redis:latest", "redis"),       // not assigned
		latest("proxy", liteRepo+":v1.98.4", liteRepo), // version from the tag
		withEnv, // version from the variable
		local,
	}, nil))
	e.svc.resolvePass(ctx)
	if r.count() != 0 {
		t.Errorf("calls = %+v, want none", r.calls)
	}
	for _, im := range e.images(t) {
		switch im.Container {
		case "web":
			if im.Version != "1.27.3" || im.VersionSource != SourceEnv {
				t.Errorf("nginx = %+v, want the variable's version", im)
			}
		case "proxy":
			if im.Version != "1.98.4" || im.VersionSource != SourceTag {
				t.Errorf("litellm = %+v, want the tag's version", im)
			}
		}
	}
}

func TestResolve_noResolverNoWorker(t *testing.T) {
	e := newSvcEnv(t, resolveWatchlist)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	e.svc.resolvePass(ctx) // no resolver: nothing to call
	if ivs, err := e.st.ImageVersions(ctx); err != nil || len(ivs) != 0 {
		t.Errorf("image versions = %+v, %v; want none without a resolver", ivs, err)
	}
	rctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.svc.Run(rctx); err != nil {
		t.Errorf("Run = %v", err)
	}
}

func TestRun_startsResolver(t *testing.T) {
	e, r, _ := resolveEnv(t, "1.98.4", nil)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	kicked := make(chan bool, 1)
	e.svc.o.Kick = func(full bool) { kicked <- full }
	r.called = make(chan struct{}, 1)
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- e.svc.Run(rctx) }()
	select {
	case full := <-kicked:
		if !full {
			t.Error("first version of the product kicked a fast pass")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not resolve after Run's first sweep")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	if r.count() != 1 {
		t.Errorf("calls = %d", r.count())
	}
}

func TestSweep_deletesOrphanImageVersions(t *testing.T) {
	e := newSvcEnv(t, resolveWatchlist)
	if _, err := e.st.PutImageVersion(ctx, store.ImageVersion{Repository: liteRepo, Digest: digest, CheckedAt: e.now},
		nil, e.now, e.now); err != nil {
		t.Fatal(err)
	}
	e.svc.sweep(ctx)
	if ivs, err := e.st.ImageVersions(ctx); err != nil || len(ivs) != 0 {
		t.Errorf("image versions = %+v, %v; want the orphan gone", ivs, err)
	}
}

func TestMapper_TagRule(t *testing.T) {
	m := NewMapper(resolveWatchlist)
	valid, less, ok := m.TagRule("litellm")
	if !ok {
		t.Fatal("no rule for litellm")
	}
	for tag, want := range map[string]string{"v1.98.4": "1.98.4", "1.98.4-stable": "1.98.4", "1.98": "", "latest": ""} {
		if v, ok := valid(tag); v != want || ok != (want != "") {
			t.Errorf("valid(%q) = %q, %v; want %q", tag, v, ok, want)
		}
	}
	if !less("1.9.0", "1.10.0") || less("1.10.0", "1.9.0") || less("1.9.0", "1.9.0") {
		t.Error("less does not order by version")
	}
	jvalid, _, ok := m.TagRule("java")
	if !ok {
		t.Fatal("no rule for java")
	}
	if v, ok := jvalid("25.0.1_8-jdk-noble"); !ok || v != "25.0.1" {
		t.Errorf("java 25 tag = %q, %v", v, ok)
	}
	if v, ok := jvalid("21.0.5_11-jdk-noble"); ok {
		t.Errorf("a major-21 tag gave java 25 the version %q", v)
	}
	if _, _, ok := m.TagRule("nope"); ok {
		t.Error("rule for an unknown product")
	}
}

// The digest worker serves the primary product only: a secondary never asks the registry, and a hit leaves it alone.
func TestResolve_ignoresSecondaries(t *testing.T) {
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "wordpress", Name: "WordPress", Kind: watch.KindWordPress, Images: []string{"**/wordpress"}},
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
	}}
	e := newSvcEnv(t, wl)
	r := &fakeResolver{version: "7.1.5"}
	e.svc.o.Resolver = r
	h := e.host(t, "web1")
	tagged := latest("tagged", "wordpress:7.1.4", "wordpress")
	tagged.VersionEnv = map[string]string{"PHP_VERSION": "8.3.36"}
	floating := latest("floating", "wordpress:latest", "wordpress")
	floating.VersionEnv = map[string]string{"PHP_VERSION": "8.3.37"}
	e.ingest(t, h, report([]agentwire.Container{tagged, floating}, nil))

	pending, err := e.svc.pendingDigests(ctx)
	if err != nil || len(pending) != 1 || pending[0] != (pendingDigest{"docker.io/library/wordpress", digest, "wordpress"}) {
		t.Fatalf("pending = %+v, %v; want the floating container's primary only", pending, err)
	}
	e.svc.resolvePass(ctx)
	if r.count() != 1 {
		t.Fatalf("calls = %+v", r.calls)
	}
	for _, im := range e.images(t) {
		wantPHP := map[string]string{"tagged": "8.3.36", "floating": "8.3.37"}[im.Container]
		if len(im.Extra) != 1 || im.Extra[0].ProductID != "php" || im.Extra[0].Version != wantPHP ||
			im.Extra[0].VersionSource != SourceEnv {
			t.Errorf("%s: extra = %+v", im.Container, im.Extra)
		}
		if im.Container == "floating" && (im.Version != "7.1.5" || im.VersionSource != SourceDigest) {
			t.Errorf("floating = %+v, want the digest's version", im)
		}
	}
}
