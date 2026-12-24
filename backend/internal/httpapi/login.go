package httpapi

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	kitsecret "github.com/trick77/ship/kit/secret"

	"github.com/trick77/radar/internal/config"
)

// loginFS carries the sign-in page and its background art into the binary: it is what an unauthenticated browser
// sees, so everything it needs must be servable without the UI bundle. all:assets keeps the directory embeddable
// while it holds only .gitkeep; the cover is optional.
//
//go:embed templates all:assets
var loginFS embed.FS

// coverPath is the sign-in background inside loginFS. Absent, its route answers 404 and the page shows its
// background colour.
const coverPath = "assets/login-cover.webp"

// maxLoginBodyBytes caps the unauthenticated login form, derived from the admin token bound config.Load enforces:
// the longest token still fits with every byte url-encoded as %XX, plus the field name.
const maxLoginBodyBytes = 4 * config.MaxAdminTokenBytes

// loginHandler serves the no-JS sign-in page and the session it mints.
type loginHandler struct {
	adminToken string
	sessions   *kitauth.Sessions
	login      *template.Template
	cover      []byte
	// oidc holds the provider once discovery succeeded; nil, or empty while the provider is unreachable or when
	// BACKEND_OIDC_ISSUER is unset. Every OIDC route then answers 404: a server without sign-in available should look
	// like it has no such endpoint, not like it has a broken one.
	oidc *atomic.Pointer[kitauth.OIDC]
	// trustedProxies is Deps.TrustedProxies.
	trustedProxies int
}

// NewLoginHandler returns the sign-in routes. They sit outside RequireAdmin: this is where an unauthenticated
// browser is sent, so gating them would loop. svc is read per request, so a provider stored after start shows up
// without a restart. trustedProxies is Deps.TrustedProxies.
func NewLoginHandler(adminToken string, svc *atomic.Pointer[kitauth.OIDC], trustedProxies int) http.Handler {
	// No cover embedded is fine: nil, and its route answers 404.
	cover, _ := fs.ReadFile(loginFS, coverPath)
	h := &loginHandler{
		adminToken: adminToken,
		sessions:   NewSessions(adminToken),
		login:      template.Must(template.ParseFS(loginFS, "templates/layout.gohtml", "templates/login.gohtml")),
		cover:      cover,
		oidc:       svc,

		trustedProxies: trustedProxies,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", h.form)
	mux.Handle("POST /login", httpx.MaxBody(maxLoginBodyBytes)(http.HandlerFunc(h.submit)))
	mux.HandleFunc("POST /logout", h.logout)
	mux.HandleFunc("GET /auth/login", h.oidcStart)
	mux.HandleFunc("GET /auth/callback", h.oidcCallback)
	mux.HandleFunc("GET /login-cover.webp", h.serveCover)
	return mux
}

// serveCover serves the sign-in background. ServeContent answers conditional and ranged requests; the zero modtime
// leaves Last-Modified off, right for bytes that only change with the binary.
func (h *loginHandler) serveCover(w http.ResponseWriter, r *http.Request) {
	if h.cover == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/webp")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	http.ServeContent(w, r, "login-cover.webp", time.Time{}, bytes.NewReader(h.cover))
}

// provider is the OIDC service, nil while browser sign-in is not available.
func (h *loginHandler) provider() *kitauth.OIDC {
	if h.oidc == nil {
		return nil
	}
	return h.oidc.Load()
}

// oidcStart sends the browser to the provider, the flow's state, nonce and PKCE verifier in transient cookies
// (radar_oidc_*).
func (h *loginHandler) oidcStart(w http.ResponseWriter, r *http.Request) {
	svc := h.provider()
	if svc == nil {
		http.NotFound(w, r)
		return
	}
	svc.Start(w, r)
}

// oidcCallback completes the flow and mints the session. Every failure renders the sign-in page with a generic
// message; the detail goes to the log, because a caller who reached here with a bad state is as likely probing as
// mistaken.
func (h *loginHandler) oidcCallback(w http.ResponseWriter, r *http.Request) {
	svc := h.provider()
	if svc == nil {
		http.NotFound(w, r)
		return
	}
	claims, err := svc.Callback(w, r)
	if err == nil {
		err = h.sessions.Issue(w, claims)
	}
	if err != nil {
		slog.Warn("OIDC callback failed", "area", "login", logging.Err(err))
		h.fail(w, r, http.StatusUnauthorized, "Sign-in did not complete.", false)
		return
	}
	slog.Info("OIDC sign-in", "area", "login", "user", claims.Username(), "subject", claims.Subject)
	http.Redirect(w, r, takeNext(w, r), http.StatusSeeOther) //nolint:gosec // G710: takeNext returns only safeNext-checked local paths
}

func (h *loginHandler) form(w http.ResponseWriter, r *http.Request) {
	// An already valid session has no business seeing the form again.
	if validSession(h.sessions, r) {
		http.Redirect(w, r, takeNext(w, r), http.StatusSeeOther) //nolint:gosec // G710: takeNext returns only safeNext-checked local paths
		return
	}
	h.render(w, r, http.StatusOK, map[string]any{"Title": "Sign in", "OIDC": h.provider() != nil})
}

// submit is the form post. The submitted value is never echoed back or logged: a wrong token is often a right token
// for something else. Both outcomes are logged with the client address the access log carries: the token
// opens everything, so guessing at it should show.
func (h *loginHandler) submit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.fail(w, r, http.StatusRequestEntityTooLarge, "The form is too large.", true)
			return
		}
		h.fail(w, r, http.StatusBadRequest, "Could not read the form.", true)
		return
	}
	ip := httpx.ClientIP(r, h.trustedProxies)
	if !kitsecret.Match(r.PostFormValue("token"), h.adminToken) {
		slog.Warn("wrong admin token", "area", "login", "ip", ip)
		h.fail(w, r, http.StatusUnauthorized, "That is not the admin token.", true)
		return
	}
	// Minted by the token, not by a person.
	if err := h.sessions.Issue(w, kitauth.Claims{Subject: adminTokenSubject}); err != nil {
		httpx.ServerError(w, r, fmt.Errorf("login: issue session: %w", err), "could not sign in")
		return
	}
	slog.Info("admin token sign-in", "area", "login", "ip", ip)
	http.Redirect(w, r, takeNext(w, r), http.StatusSeeOther) //nolint:gosec // G710: takeNext returns only safeNext-checked local paths
}

func (h *loginHandler) logout(w http.ResponseWriter, r *http.Request) {
	h.sessions.Clear(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// fail renders the sign-in page again with msg. tokenError marks a failed token submit: the token form is then
// rendered open, where the user was typing, instead of folded behind the provider button.
func (h *loginHandler) fail(w http.ResponseWriter, r *http.Request, status int, msg string, tokenError bool) {
	h.render(w, r, status, map[string]any{"Title": "Sign in", "Error": msg, "OIDC": h.provider() != nil,
		"TokenError": tokenError})
}

// render executes into a buffer before writing: executing straight to the ResponseWriter commits the status on the
// first byte, so a template failing halfway would leave a truncated page.
func (h *loginHandler) render(w http.ResponseWriter, r *http.Request, status int, data map[string]any) {
	var buf bytes.Buffer
	if err := h.login.ExecuteTemplate(&buf, "layout", data); err != nil {
		httpx.ServerError(w, r, fmt.Errorf("login: render: %w", err), "the page could not be rendered")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err := buf.WriteTo(w); err != nil {
		slog.ErrorContext(r.Context(), "write response", "area", "login", logging.Err(err))
	}
}
