// Package httpapi is the hub's HTTP surface: the JSON API under /api, kit's probes, and the embedded UI on every
// other path.
package httpapi

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/radar/internal/agentwire"
	"github.com/trick77/radar/internal/inventory"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/web"
)

// Deps is what the handler serves from.
type Deps struct {
	Log *slog.Logger
	// Dist is the built UI.
	Dist  fs.FS
	Store *store.Store
	// Secret signs and checks mute tokens; with none every mute link is unknown.
	Secret []byte
	// Events feeds /api/v1/events; nil gives the handler a hub of its own.
	Events *Hub
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Inventory takes the agents' reports; nil serves no agent route.
	Inventory *inventory.Service
	// HostDropAfter is how long a host may stay silent before it shows as dropped; zero is 7 days.
	HostDropAfter time.Duration
	// AdminToken guards /api/v1/ and the UI, as a Bearer header or through the session cookie it signs; "" denies
	// every request there.
	AdminToken string
	// OIDC is the browser sign-in through the identity provider, read per request: discovery may succeed only after
	// start. A nil pointer or an empty one offers the admin token only.
	OIDC *atomic.Pointer[kitauth.OIDC]
	// MCPToken is the only credential /mcp takes, as a Bearer header; "" serves no /mcp at all.
	MCPToken string
	// PublicURL is the base of the links in MCP answers, without a trailing slash; "" leaves them out.
	PublicURL string
	// Kick asks the poller for an early pass after a running version was set by hand, a full one for a product's
	// first version; nil when there is no poller (offline).
	Kick func(full bool)
	// TrustedProxies is the number of proxies in front, for the logged client address: with 0 X-Forwarded-For is
	// ignored, a caller can write anything into it.
	TrustedProxies int
}

// api holds the handlers' dependencies.
type api struct {
	d        Deps
	sessions *kitauth.Sessions
}

// now is the current time in UTC.
func (a *api) now() time.Time { return a.d.Now().UTC() }

// maxBodyBytes bounds every request body at the largest one a route takes, the agent report; routes that take less
// tighten it (mute JSON, the login form).
const maxBodyBytes = agentwire.MaxBody

// New returns the hub's root handler.
//
// Every route is reachable from the internet through Traefik, so the credential each one answers to is decided here:
// the probes, the agent report and /mcp (its own token) sit outside the admin gate, the sign-in routes too (gating
// them would loop), everything else needs a session or the admin token as Bearer.
//
// The access log is outermost, so a panic's line and its 500 carry the request id; the security headers sit outside
// Recover, so a 500 keeps them too. The probes are not logged. Every API answer is JSON and never cached.
func New(d Deps) http.Handler {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Events == nil {
		d.Events = NewHub()
	}
	a := &api{d: d, sessions: NewSessions(d.AdminToken)}

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"version": version.String()})
	})
	apiMux.HandleFunc("GET /api/v1/me", a.me)
	apiMux.HandleFunc("GET /api/v1/overview", a.overview)
	apiMux.HandleFunc("GET /api/v1/findings", a.findings)
	apiMux.HandleFunc("GET /api/v1/products/{id}", a.product)
	apiMux.HandleFunc("POST /api/v1/products/{id}/running", a.postRunning)
	apiMux.HandleFunc("GET /api/v1/hosts", a.hosts)
	apiMux.HandleFunc("GET /api/v1/hosts/{name}", a.host)
	apiMux.HandleFunc("GET /api/v1/vulns/{id}", a.vuln)
	apiMux.HandleFunc("GET /api/v1/network", a.network)
	apiMux.HandleFunc("POST /api/v1/network/entries", a.postEntry)
	apiMux.HandleFunc("DELETE /api/v1/network/entries/{id}", a.deleteEntry)
	// GET only reads the mute state: chat apps prefetch a link with GET, the mutation is POST.
	apiMux.HandleFunc("GET /api/v1/mute/{token}", a.getMute)
	apiMux.HandleFunc("POST /api/v1/mute/{token}", a.postMute)
	apiMux.HandleFunc("GET /api/v1/events", a.events)

	mux := http.NewServeMux()
	// The probes take no credential: the container healthcheck has none. kit answers them to a local caller only.
	httpx.Health(mux, d.Log)

	// Agent API: the only routes under /api/agent/, authenticated by the host's own token. The admin gate wraps
	// /api/v1/ and the UI, never /api/agent/: an agent has no browser session.
	if d.Inventory != nil {
		mux.HandleFunc("POST "+agentwire.Path, a.postReport)
	}

	// Sign-in, outside the gate: this is where an unauthenticated browser is sent. /login-cover.webp is registered
	// here rather than left to the UI below, which would answer a signed-out browser's image request with a redirect.
	login := NewLoginHandler(d.AdminToken, d.OIDC, d.TrustedProxies)
	for _, route := range []string{"GET /login", "POST /login", "POST /logout", "GET /auth/login", "GET /auth/callback",
		"GET /login-cover.webp"} {
		mux.Handle(route, login)
	}

	// The icons and the web manifest, outside the gate too: the sign-in page shows the icon, and a browser fetches the
	// manifest without cookies even when signed in.
	public := web.PublicAssets(d.Dist)
	for _, p := range web.PublicAssetPaths {
		mux.Handle("GET /"+p, public)
	}

	// MCP, outside the admin gate: it takes its own token and nothing else, and that token opens nothing else. Without
	// one the path is a plain 404, never the gated UI's sign-in redirect or page.
	if d.MCPToken != "" {
		mux.Handle("/mcp", a.mcp())
	} else {
		mux.HandleFunc("/mcp", func(w http.ResponseWriter, _ *http.Request) { notFound(w) })
	}

	// The API answers 401 to a caller without a credential; the UI sends the browser to the sign-in page, which
	// returns it to the page it asked for (a mute link included).
	mux.Handle("/api/v1/", RequireAdmin(d.AdminToken, false, a.markPolled(apiMux)))
	mux.Handle("/", RequireAdmin(d.AdminToken, true, web.Handler(d.Dist)))

	// CrossOrigin: SameSite=Lax still sends the session cookie on a form POST from a sibling subdomain, so a
	// cross-origin browser mutation is refused everywhere, /login and /logout included. An agent sends neither
	// Sec-Fetch-Site nor Origin and passes. MaxBody bounds body reads at the largest body a route takes.
	return httpx.Chain(mux,
		httpx.AccessLog(d.Log, httpx.AccessLogOptions{RoutineLevel: slog.LevelInfo,
			ClientIP: func(r *http.Request) string { return httpx.ClientIP(r, d.TrustedProxies) }}),
		httpx.SecurityHeaders(httpx.DefaultCSP),
		httpx.Recover(d.Log),
		httpx.CrossOrigin,
		httpx.MaxBody(maxBodyBytes),
	)
}

// polledKey marks a request's context when a poller judges the running versions.
type polledKey struct{}

// markPolled tells every reader of a request whether a poller runs: without one nothing is ever judged, so no
// version may show as waiting for it.
func (a *api) markPolled(next http.Handler) http.Handler {
	if a.d.Kick == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), polledKey{}, true)))
	})
}

// notFound answers 404 in kit's error shape.
func notFound(w http.ResponseWriter) { httpx.WriteError(w, http.StatusNotFound, "not found") }

// failed logs err and answers 500.
func failed(w http.ResponseWriter, r *http.Request, err error) {
	httpx.ServerError(w, r, err, "internal error")
}

// reader opens a request's reader; false after it answered 500.
func (a *api) reader(w http.ResponseWriter, r *http.Request) (*reader, bool) {
	rd, err := newReader(r.Context(), a.d.Store, a.now())
	if err != nil {
		failed(w, r, err)
		return nil, false
	}
	return rd, true
}
