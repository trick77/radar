package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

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

type resolveCall struct {
	repository, digest string
	skip               int
}

// fakeResolver answers every lookup with version, no older versions left, and err (or with answer when set) and
// records the calls.
type fakeResolver struct {
	mu      sync.Mutex
	version string
	err     error
	answer  func(skip int) (version string, next int)
	pick    []string // when set: answers the first of these the caller's rule accepts, "" when none
	calls   []resolveCall
	called  chan struct{} // gets a value per call when set
}

func (f *fakeResolver) Resolve(_ context.Context, repository, digest string, skip int,
	valid func(string) (string, bool), less func(a, b string) bool) (string, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, resolveCall{repository, digest, skip})
	version, next, err := f.version, 0, f.err
	if f.answer != nil {
		version, next = f.answer(skip)
	}
	pick := f.pick
	f.mu.Unlock()
	if f.called != nil {
		f.called <- struct{}{}
	}
	if valid == nil || less == nil {
		return "", 0, errors.New("no rule")
	}
	if pick != nil {
		version = ""
		for _, v := range pick {
			if got, ok := valid(v); ok && got == v {
				return v, 0, err
			}
		}
	}
	return version, next, err
}

// versionsResolver answers like a registry whose product has n versions, newest first ("1.0.<n-1>" down to "1.0.0"),
// the digest on the hit-th newest (1-based; 0 = none), asked 25 at a time.
func versionsResolver(n, hit int) func(skip int) (string, int) {
	return func(skip int) (string, int) {
		end := min(skip+25, n)
		if hit > skip && hit <= end {
			return fmt.Sprintf("1.0.%d", n-hit), 0
		}
		if end < n {
			return "", end
		}
		return "", 0
	}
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
	if err != nil || len(pending) != 1 || pending[0] != (pendingDigest{liteRepo, digest, "litellm", 0}) {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	e.kicks, e.changes = nil, 0

	e.svc.resolvePass(ctx)
	if r.count() != 1 || r.calls[0] != (resolveCall{liteRepo, digest, 0}) {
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
	iv, ok, err := e.st.ImageVersionOf(ctx, liteRepo, digest, "litellm")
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

func TestResolve_secondPassFindsThe30thNewest(t *testing.T) {
	e, r, _ := resolveEnv(t, "", nil)
	r.answer = versionsResolver(40, 30)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	e.svc.resolvePass(ctx)
	if iv, _, err := e.st.ImageVersionOf(ctx, liteRepo, digest, "litellm"); err != nil || iv.Version != "" || iv.Searched != 25 {
		t.Fatalf("after the first pass = %+v, %v; want a miss with 25 searched", iv, err)
	}
	e.now = e.now.Add(resolveContinue - time.Minute)
	e.svc.resolvePass(ctx)
	if r.count() != 1 {
		t.Fatalf("calls = %d before the search goes on, want 1", r.count())
	}
	e.now = e.now.Add(2 * time.Minute)
	e.svc.resolvePass(ctx)
	if r.count() != 2 || r.calls[1] != (resolveCall{liteRepo, digest, 25}) {
		t.Fatalf("calls = %+v, want the second from 25 on", r.calls)
	}
	if im := onlyImage(t, e, h.ID); im.Version != "1.0.10" || im.VersionSource != SourceDigest {
		t.Errorf("image = %+v, want the 30th-newest version", im)
	}
	if iv, _, _ := e.st.ImageVersionOf(ctx, liteRepo, digest, "litellm"); iv.Version != "1.0.10" || iv.Searched != 0 {
		t.Errorf("stored = %+v", iv)
	}
	e.now = e.now.Add(48 * time.Hour)
	e.svc.resolvePass(ctx)
	if r.count() != 2 {
		t.Errorf("calls = %d, want a hit to be final", r.count())
	}
}

// A failed lookup (a truncated tag list) is no exhausted miss: the search keeps its progress.
func TestResolve_errorKeepsSearchProgress(t *testing.T) {
	e, r, _ := resolveEnv(t, "", nil)
	r.answer = versionsResolver(100, 0)
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	e.svc.resolvePass(ctx)
	r.mu.Lock()
	r.err = errors.New("registry ghcr.io: berriai/litellm: tag list truncated after 20 pages")
	r.mu.Unlock()
	e.now = e.now.Add(resolveContinue)
	e.svc.resolvePass(ctx)
	iv, _, err := e.st.ImageVersionOf(ctx, liteRepo, digest, "litellm")
	if err != nil || iv.Version != "" || iv.Searched != 25 || !iv.CheckedAt.Equal(e.now) {
		t.Fatalf("after the error = %+v, %v; want the miss with its 25 searched kept", iv, err)
	}
	r.mu.Lock()
	r.err = nil
	r.mu.Unlock()
	e.now = e.now.Add(resolveContinue)
	e.svc.resolvePass(ctx)
	var skips []int
	for _, c := range r.calls {
		skips = append(skips, c.skip)
	}
	if !slices.Equal(skips, []int{0, 25, 25}) {
		t.Errorf("skips = %v, want the search to go on from 25 after the error", skips)
	}
}

func TestResolve_exhaustedSearchStartsOverAfterSixHours(t *testing.T) {
	for _, tc := range []struct {
		name  string
		n     int
		skips []int
	}{
		{"out of versions", 30, []int{0, 25}},
		{"cap reached", 1000, []int{0, 25, 50, 75, 100, 125, 150, 175}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, r, _ := resolveEnv(t, "", nil)
			r.answer = versionsResolver(tc.n, 0)
			h := e.host(t, "web1")
			e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
			for range len(tc.skips) + 2 {
				e.svc.resolvePass(ctx)
				e.now = e.now.Add(resolveContinue)
			}
			var got []int
			for _, c := range r.calls {
				got = append(got, c.skip)
			}
			if !slices.Equal(got, tc.skips) {
				t.Fatalf("skips = %v, want %v", got, tc.skips)
			}
			iv, _, err := e.st.ImageVersionOf(ctx, liteRepo, digest, "litellm")
			if err != nil || iv.Version != "" || iv.Searched != 0 {
				t.Fatalf("stored = %+v, %v; want an exhausted miss", iv, err)
			}
			e.now = iv.CheckedAt.Add(resolveRetry - time.Minute)
			e.svc.resolvePass(ctx)
			if r.count() != len(tc.skips) {
				t.Fatalf("calls = %d before resolveRetry, want %d", r.count(), len(tc.skips))
			}
			e.now = e.now.Add(2 * time.Minute)
			e.svc.resolvePass(ctx)
			if r.count() != len(tc.skips)+1 || r.calls[len(tc.skips)].skip != 0 {
				t.Errorf("calls = %+v, want one more from the newest version on", r.calls)
			}
		})
	}
}

// A hit stored for the image's earlier product is no answer for its current one: the digest is asked again for it, and
// the earlier product's answer stays.
func TestResolve_hitOfAnotherProductAskedAgain(t *testing.T) {
	temurin := func(id string, major int) watch.Product {
		return watch.Product{ID: id, Name: id, Kind: watch.KindJDK, Major: major, Distribution: "temurin",
			Images: []string{"**/eclipse-temurin"}}
	}
	java25, java21 := temurin("java25", 25), temurin("java21", 21)
	const repo = "docker.io/library/eclipse-temurin"
	e := newSvcEnv(t, watch.Watchlist{Products: []watch.Product{java25, java21}})
	r := &fakeResolver{version: "25.0.1"}
	e.svc.o.Resolver = r
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("jre", "eclipse-temurin:latest", "eclipse-temurin")}, nil))
	e.svc.resolvePass(ctx)
	if im := onlyImage(t, e, h.ID); im.ProductID != "java25" || im.Version != "25.0.1" {
		t.Fatalf("first mapping = %+v", im)
	}

	// The watchlist now lists java21 first: the image is java21's, and 25.0.1 is no version of it.
	wl := watch.Watchlist{Products: []watch.Product{java21, java25}}
	e.svc = e.service(wl)
	e.svc.o.Resolver = r
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if im := onlyImage(t, e, h.ID); im.ProductID != "java21" || im.Version != "" {
		t.Fatalf("after the remap = %+v, want java21 without a version", im)
	}
	pending, err := e.svc.pendingDigests(ctx)
	if err != nil || len(pending) != 1 || pending[0] != (pendingDigest{repo, digest, "java21", 0}) {
		t.Fatalf("pending = %+v, %v; want the digest asked again for java21", pending, err)
	}
	r.version = "21.0.5"
	e.svc.resolvePass(ctx)
	if r.count() != 2 {
		t.Fatalf("calls = %+v", r.calls)
	}
	if im := onlyImage(t, e, h.ID); im.Version != "21.0.5" || im.VersionSource != SourceDigest {
		t.Errorf("image = %+v, want java21's version", im)
	}
	if iv, _, _ := e.st.ImageVersionOf(ctx, repo, digest, "java21"); iv.Version != "21.0.5" {
		t.Errorf("stored = %+v, want java21's answer", iv)
	}
	if iv, _, _ := e.st.ImageVersionOf(ctx, repo, digest, "java25"); iv.Version != "25.0.1" {
		t.Errorf("java25's answer = %+v, want it kept", iv)
	}
}

// A stored hit that no longer passes its product's rule (the product's major changed in the watchlist) counts as
// never given: the digest is asked again.
func TestResolve_hitFailingTheProductsRuleAskedAgain(t *testing.T) {
	java := func(major int) watch.Product {
		return watch.Product{ID: "java", Name: "Java", Kind: watch.KindJDK, Major: major, Distribution: "temurin",
			Images: []string{"**/eclipse-temurin"}}
	}
	e := newSvcEnv(t, watch.Watchlist{Products: []watch.Product{java(25)}})
	r := &fakeResolver{version: "25.0.1"}
	e.svc.o.Resolver = r
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("jre", "eclipse-temurin:latest", "eclipse-temurin")}, nil))
	e.svc.resolvePass(ctx)

	e.svc = e.service(watch.Watchlist{Products: []watch.Product{java(21)}})
	e.svc.o.Resolver = r
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	if im := onlyImage(t, e, h.ID); im.Version != "" {
		t.Fatalf("after the remap = %+v, want no version from the stale hit", im)
	}
	pending, err := e.svc.pendingDigests(ctx)
	if err != nil || len(pending) != 1 || pending[0].skip != 0 {
		t.Fatalf("pending = %+v, %v; want the digest asked again from the newest", pending, err)
	}
}

// Two products map containers of one repository digest (jdk-21 by its tag, jdk-17 by :latest): each keeps its own
// answer, a miss for one never touches the other's hit, and a restart's remap keeps both.
func TestResolve_twoProductsOneDigest(t *testing.T) {
	temurin := func(id string, major int) watch.Product {
		return watch.Product{ID: id, Name: id, Kind: watch.KindJDK, Major: major, Distribution: "temurin",
			Images: []string{"**/eclipse-temurin"}}
	}
	const repo = "docker.io/library/eclipse-temurin"
	wl := watch.Watchlist{Products: []watch.Product{temurin("jdk-17", 17), temurin("jdk-21", 21)}}
	e := newSvcEnv(t, wl)
	r := &fakeResolver{pick: []string{"21.0.5"}} // jdk-17's rule finds nothing: a miss
	e.svc.o.Resolver = r
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{
		latest("by-tag", "eclipse-temurin:21", "eclipse-temurin"),
		latest("floating", "eclipse-temurin:latest", "eclipse-temurin"),
	}, nil))
	byContainer := func() map[string]store.HostImage {
		t.Helper()
		out := map[string]store.HostImage{}
		for _, im := range e.images(t) {
			out[im.Container] = im
		}
		return out
	}
	if ims := byContainer(); ims["by-tag"].ProductID != "jdk-21" || ims["floating"].ProductID != "jdk-17" {
		t.Fatalf("mapping = %+v", ims)
	}
	e.svc.resolvePass(ctx)
	if r.count() != 2 {
		t.Fatalf("calls = %+v, want one per product", r.calls)
	}
	hit, _, _ := e.st.ImageVersionOf(ctx, repo, digest, "jdk-21")
	miss, ok, _ := e.st.ImageVersionOf(ctx, repo, digest, "jdk-17")
	if hit.Version != "21.0.5" || !ok || miss.Version != "" {
		t.Fatalf("answers: jdk-21 %+v, jdk-17 %+v (%v)", hit, miss, ok)
	}

	// jdk-17's retry is a miss again: jdk-21's hit stays.
	e.now = e.now.Add(resolveRetry + time.Minute)
	e.svc.resolvePass(ctx)
	if r.count() != 3 || r.calls[2].repository != repo {
		t.Fatalf("calls = %+v, want jdk-17 asked again only", r.calls)
	}
	if got, _, _ := e.st.ImageVersionOf(ctx, repo, digest, "jdk-21"); got != hit {
		t.Errorf("jdk-21's answer = %+v, want %+v", got, hit)
	}

	e.now = e.now.Add(resolveRetry + time.Minute)
	r.mu.Lock()
	r.pick = []string{"21.0.5", "17.0.13"}
	r.mu.Unlock()
	e.svc.resolvePass(ctx)
	if ims := byContainer(); ims["by-tag"].Version != "21.0.5" || ims["floating"].Version != "17.0.13" {
		t.Fatalf("versions = %+v", ims)
	}

	// A restart's remap reads both answers back.
	e.svc = e.service(wl)
	if err := e.svc.Remap(ctx); err != nil {
		t.Fatal(err)
	}
	ims := byContainer()
	if ims["by-tag"].Version != "21.0.5" || ims["by-tag"].VersionSource != SourceDigest ||
		ims["floating"].Version != "17.0.13" || ims["floating"].VersionSource != SourceDigest {
		t.Errorf("after the remap = %+v", ims)
	}
	for id, want := range map[string]string{"jdk-21": "21.0.5", "jdk-17": "17.0.13"} {
		if rvs := e.running(t, id); len(rvs) != 1 || rvs[0].Version != want {
			t.Errorf("%s running = %+v", id, rvs)
		}
	}
}

func TestResolve_errorStoredAsMissAndWarned(t *testing.T) {
	e, r, logs := resolveEnv(t, "", errors.New("registry ghcr.io: berriai/litellm: rate limited (status 429)"))
	h := e.host(t, "web1")
	e.ingest(t, h, report([]agentwire.Container{latest("proxy", liteRepo+":latest", liteRepo)}, nil))
	e.svc.resolvePass(ctx)
	if iv, ok, err := e.st.ImageVersionOf(ctx, liteRepo, digest, "litellm"); err != nil || !ok || iv.Version != "" {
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
	if full := waittest.Recv(t, "the worker's kick after Run's first sweep", kicked); !full {
		t.Error("first version of the product kicked a fast pass")
	}
	cancel()
	if err := waittest.Recv(t, "Run returning", done); err != nil {
		t.Errorf("Run = %v", err)
	}
	if r.count() != 1 {
		t.Errorf("calls = %d", r.count())
	}
}

func TestSweep_deletesOrphanImageVersions(t *testing.T) {
	e := newSvcEnv(t, resolveWatchlist)
	if _, err := e.st.PutImageVersion(ctx, store.ImageVersion{Repository: liteRepo, Digest: digest,
		ProductID: "litellm", CheckedAt: e.now},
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
	if err != nil || len(pending) != 1 ||
		pending[0] != (pendingDigest{"docker.io/library/wordpress", digest, "wordpress", 0}) {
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
