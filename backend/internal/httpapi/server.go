// Package httpapi is the server's HTTP surface: the JSON API under /api, kit's probes, and the embedded UI on every
// other path.
package httpapi

import (
	"io/fs"
	"log/slog"
	"net/http"
	"time"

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
}

// api holds the handlers' dependencies.
type api struct {
	d Deps
}

// now is the current time in UTC.
func (a *api) now() time.Time { return a.d.Now().UTC() }

// New returns the server's root handler. The access log is outermost, so a panic's line and its 500 carry the request
// id; the security headers sit outside Recover, so a 500 keeps them too. The probes are not logged. Every API answer
// is JSON and never cached.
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
	a := &api{d: d}
	mux := http.NewServeMux()
	httpx.Health(mux, d.Log)
	mux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"version": version.String()})
	})
	mux.HandleFunc("GET /api/v1/overview", a.overview)
	mux.HandleFunc("GET /api/v1/findings", a.findings)
	mux.HandleFunc("GET /api/v1/products/{id}", a.product)
	mux.HandleFunc("GET /api/v1/hosts", a.hosts)
	mux.HandleFunc("GET /api/v1/hosts/{name}", a.host)
	mux.HandleFunc("GET /api/v1/vulns/{id}", a.vuln)
	mux.HandleFunc("GET /api/v1/mute/{token}", a.getMute)
	mux.HandleFunc("POST /api/v1/mute/{token}", a.postMute)
	mux.HandleFunc("GET /api/v1/events", a.events)

	// Agent API: the only routes under /api/agent/, authenticated by the host's own token. A user login layer (OIDC)
	// wraps /api/v1/ and the UI, never /api/agent/: an agent has no browser session.
	if d.Inventory != nil {
		mux.HandleFunc("POST "+agentwire.Path, a.postReport)
	}

	mux.Handle("/", web.Handler(d.Dist))
	return httpx.Chain(mux,
		httpx.AccessLog(d.Log, httpx.AccessLogOptions{RoutineLevel: slog.LevelInfo}),
		httpx.SecurityHeaders(httpx.DefaultCSP),
		httpx.Recover(d.Log),
	)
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
