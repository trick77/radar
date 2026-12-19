package hook

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/radar/internal/store"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type request struct {
	body   string
	header http.Header
	path   string
}

// endpoint records requests and answers with status(n) for the n-th request (from 1).
type endpoint struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []request
	status func(n int, r *http.Request) int
}

func newEndpoint(t *testing.T, status func(n int, r *http.Request) int) *endpoint {
	t.Helper()
	e := &endpoint{status: status}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.reqs = append(e.reqs, request{body: string(b), header: r.Header.Clone(), path: r.URL.Path})
		n := len(e.reqs)
		e.mu.Unlock()
		code := e.status(n, r)
		if code >= 300 && code < 400 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) requests() []request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]request(nil), e.reqs...)
}

func always(code int) func(int, *http.Request) int {
	return func(int, *http.Request) int { return code }
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func queue(t *testing.T, st *store.Store, dedup, payload string, at time.Time) {
	t.Helper()
	a := &store.Alert{ProductID: "p", Dedup: dedup, Level: store.LevelNow, Title: "t", Body: "b", CreatedAt: at}
	if ok, err := st.QueueAlertHook(t.Context(), a, []byte(payload), at); err != nil || !ok {
		t.Fatalf("queue %s = %v, %v", dedup, ok, err)
	}
}

func pending(t *testing.T, st *store.Store) []store.HookDelivery {
	t.Helper()
	p, err := st.PendingHooks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func newDeliverer(st *store.Store, url string, hc *http.Client, c *clock) *Deliverer {
	return New(Options{Store: st, URL: url, Token: "s3cret", HTTP: hc, Now: c.now})
}

func run(t *testing.T, d *Deliverer) {
	t.Helper()
	if err := d.Run(t.Context()); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestDelivers(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, always(http.StatusAccepted))
	c := &clock{t: t0}
	queue(t, st, "a", `{"schema":1}`, t0)
	id := pending(t, st)[0].ID
	d := newDeliverer(st, e.srv.URL+"/in", e.srv.Client(), c)
	run(t, d)
	reqs := e.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	r := reqs[0]
	if r.body != `{"schema":1}` || r.path != "/in" {
		t.Errorf("body %q path %q", r.body, r.path)
	}
	for k, want := range map[string]string{
		"Authorization":   "Bearer s3cret",
		"Idempotency-Key": strconv.FormatInt(id, 10),
		"Content-Type":    "application/json",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if ua := r.header.Get("User-Agent"); !strings.HasPrefix(ua, "radar/") ||
		!strings.HasSuffix(ua, "(+https://github.com/trick77/radar)") {
		t.Errorf("User-Agent = %q", ua)
	}
	if p := pending(t, st); len(p) != 0 {
		t.Errorf("pending = %v", p)
	}
	ss, err := st.SourceState(t.Context(), Source)
	if err != nil || ss.LastOK == nil || ss.ErrText != "" {
		t.Errorf("source state = %+v, %v", ss, err)
	}
	run(t, d)
	if n := len(e.requests()); n != 1 {
		t.Errorf("requests after second Run = %d, want 1", n)
	}
}

func TestRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want time.Duration
	}{{1, 5 * time.Minute}, {2, 15 * time.Minute}, {3, time.Hour}, {4, 3 * time.Hour}, {5, 6 * time.Hour},
		{9, 6 * time.Hour}} {
		if got := retryAfter(tc.n); got != tc.want {
			t.Errorf("retryAfter(%d) = %v, want %v", tc.n, got, tc.want)
		}
	}
}

func TestBackoff(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, always(http.StatusServiceUnavailable))
	c := &clock{t: t0}
	queue(t, st, "a", `{}`, t0)
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	run(t, d)
	p := pending(t, st)
	if len(p) != 1 || p[0].Attempts != 1 || p[0].LastError != "status 503" {
		t.Fatalf("pending = %+v", p)
	}
	ss, err := st.SourceState(t.Context(), Source)
	if err != nil || ss.ErrText != "1 of 1 deliveries failed: status 503" {
		t.Errorf("source state = %+v, %v", ss, err)
	}
	// Each step: just before the wait, nothing; at the wait, one more request.
	want := 1
	for attempts, wait := range []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour,
		6 * time.Hour, 6 * time.Hour} {
		c.add(wait - time.Second)
		run(t, d)
		if n := len(e.requests()); n != want {
			t.Fatalf("after %d attempts, before %v: requests = %d, want %d", attempts+1, wait, n, want)
		}
		c.add(time.Second)
		run(t, d)
		want++
		if n := len(e.requests()); n != want {
			t.Fatalf("after %d attempts, at %v: requests = %d, want %d", attempts+1, wait, n, want)
		}
		if got := pending(t, st)[0].Attempts; got != want {
			t.Fatalf("attempts = %d, want %d", got, want)
		}
	}
}

func TestRedirectIsFailure(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, func(_ int, r *http.Request) int {
		if r.URL.Path == "/elsewhere" {
			return http.StatusOK
		}
		return http.StatusFound
	})
	c := &clock{t: t0}
	queue(t, st, "a", `{}`, t0)
	run(t, newDeliverer(st, e.srv.URL+"/in", e.srv.Client(), c))
	reqs := e.requests()
	if len(reqs) != 1 || reqs[0].path != "/in" {
		t.Fatalf("requests = %+v", reqs)
	}
	if p := pending(t, st); len(p) != 1 || p[0].Attempts != 1 || p[0].LastError != "status 302" {
		t.Errorf("pending = %+v", p)
	}
}

func TestGiveUp(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, always(http.StatusOK))
	c := &clock{t: t0.Add(MaxAge)}
	queue(t, st, "a", `{}`, t0)
	run(t, newDeliverer(st, e.srv.URL, e.srv.Client(), c))
	if n := len(e.requests()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	if p := pending(t, st); len(p) != 0 {
		t.Errorf("pending = %+v", p)
	}
	acts, err := st.RecentActivity(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(acts) != 1 || acts[0].Kind != "hook-failed" || !strings.Contains(acts[0].Text, "within 72 hours (0 attempts)") {
		t.Errorf("activity = %+v", acts)
	}
}

func TestGiveUpClearsFailedSource(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, always(http.StatusInternalServerError))
	c := &clock{t: t0}
	queue(t, st, "a", `{}`, t0)
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	run(t, d)
	if ss, _ := st.SourceState(t.Context(), Source); ss.ErrText == "" {
		t.Fatalf("source state = %+v, want failing", ss)
	}
	c.add(MaxAge)
	run(t, d)
	if n := len(e.requests()); n != 1 {
		t.Errorf("requests = %d, want 1", n)
	}
	if ss, err := st.SourceState(t.Context(), Source); err != nil || ss.ErrText != "" {
		t.Errorf("source state = %+v, %v; want ok", ss, err)
	}
}

func TestEndpointDown(t *testing.T) {
	st := openStore(t)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	hc, url := srv.Client(), srv.URL+"/in?k=v"
	srv.Close()
	c := &clock{t: t0}
	queue(t, st, "a", `{}`, t0)
	queue(t, st, "b", `{}`, t0.Add(time.Second))
	run(t, newDeliverer(st, url, hc, c))
	p := pending(t, st)
	if len(p) != 2 || p[0].Attempts != 1 || p[1].Attempts != 0 {
		t.Fatalf("pending = %+v", p)
	}
	if strings.Contains(p[0].LastError, "k=v") || strings.Contains(p[0].LastError, "s3cret") ||
		strings.Contains(p[0].LastError, "\n") || p[0].LastError == "" {
		t.Errorf("last error = %q", p[0].LastError)
	}
	if ss, _ := st.SourceState(t.Context(), Source); !strings.HasPrefix(ss.ErrText, "1 of 1 deliveries failed: ") {
		t.Errorf("source state = %+v", ss)
	}
}

func TestOneFailureDoesNotBlock(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, func(n int, _ *http.Request) int {
		if n == 1 {
			return http.StatusInternalServerError
		}
		return http.StatusOK
	})
	c := &clock{t: t0}
	queue(t, st, "a", `{"n":1}`, t0)
	queue(t, st, "b", `{"n":2}`, t0.Add(time.Second))
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	run(t, d)
	reqs := e.requests()
	if len(reqs) != 2 || reqs[0].body != `{"n":1}` || reqs[1].body != `{"n":2}` {
		t.Fatalf("requests = %+v", reqs)
	}
	p := pending(t, st)
	if len(p) != 1 || p[0].Payload != `{"n":1}` || p[0].Attempts != 1 {
		t.Fatalf("pending = %+v", p)
	}
	if ss, _ := st.SourceState(t.Context(), Source); ss.ErrText != "1 of 2 deliveries failed: status 500" {
		t.Errorf("source state = %+v", ss)
	}
	c.add(5 * time.Minute)
	run(t, d)
	if n := len(e.requests()); n != 3 {
		t.Fatalf("requests = %d, want 3", n)
	}
	if p := pending(t, st); len(p) != 0 {
		t.Errorf("pending = %+v", p)
	}
	if ss, err := st.SourceState(t.Context(), Source); err != nil || ss.ErrText != "" {
		t.Errorf("source state = %+v, %v; want ok", ss, err)
	}
}

func TestNoURL(t *testing.T) {
	st := openStore(t)
	c := &clock{t: t0}
	queue(t, st, "a", `{}`, t0)
	run(t, newDeliverer(st, "", nil, c))
	if p := pending(t, st); len(p) != 1 || p[0].Attempts != 0 {
		t.Errorf("pending = %+v", p)
	}
	if ss, err := st.SourceState(t.Context(), Source); err != nil || ss.Source != "" {
		t.Errorf("source state = %+v, %v; want none", ss, err)
	}
}

func TestCancelled(t *testing.T) {
	st := openStore(t)
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close
	c := &clock{t: t0}
	queue(t, st, "a", `{}`, t0)
	d := newDeliverer(st, srv.URL, srv.Client(), c)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	waittest.Recv(t, "the request", arrived)
	cancel()
	if err := waittest.Recv(t, "Run returning", done); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if p := pending(t, st); len(p) != 1 || p[0].Attempts != 0 || p[0].LastError != "" {
		t.Errorf("pending = %+v", p)
	}
	if ss, _ := st.SourceState(t.Context(), Source); ss.Source != "" {
		t.Errorf("source state = %+v; want none", ss)
	}
}

func TestRedact(t *testing.T) {
	if got := redact("https://u:p@h.example/x?token=1#f"); got != "https://h.example/x" {
		t.Errorf("redact = %q", got)
	}
}
