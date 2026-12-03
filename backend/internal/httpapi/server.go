// Package httpapi is the server's HTTP surface: the JSON API under /api, kit's probes, and the embedded UI on every
// other path.
package httpapi

import (
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/radar/web"
)

// New returns the server's root handler, serving the UI from dist. The access log is outermost, so a panic's line
// and its 500 carry the request id; the security headers sit outside Recover, so a 500 keeps them too. The probes are
// not logged.
func New(log *slog.Logger, dist fs.FS) http.Handler {
	mux := http.NewServeMux()
	httpx.Health(mux, log)
	mux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"version": version.String()})
	})
	mux.Handle("/", web.Handler(dist))
	return httpx.Chain(mux,
		httpx.AccessLog(log, httpx.AccessLogOptions{RoutineLevel: slog.LevelInfo}),
		httpx.SecurityHeaders(httpx.DefaultCSP),
		httpx.Recover(log),
	)
}
