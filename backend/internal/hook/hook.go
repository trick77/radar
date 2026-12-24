// Package hook delivers the queued hook payloads (table hook_delivery) to one configured HTTPS endpoint by POST,
// retrying failed deliveries with growing delay and giving them up after MaxAge, like the alert sender.
package hook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/trick77/ship/kit/logging"
	kitversion "github.com/trick77/ship/kit/version"

	"github.com/trick77/radar/internal/store"
)

// Source is the name the deliverer reports under in the overview's source states.
const Source = "hook"

// MaxAge is how long a delivery may stay undelivered: older, it is given up (activity hook-failed once).
const MaxAge = 72 * time.Hour

const (
	defaultTimeout = 30 * time.Second
	maxDrain       = 64 << 10
)

// retryAfter is the wait after the n-th failed attempt (n from 1): 5, 15, 60, 180 minutes, then every 6 hours.
func retryAfter(n int) time.Duration {
	steps := []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour}
	if n >= 1 && n <= len(steps) {
		return steps[n-1]
	}
	return 6 * time.Hour
}

// Options configure a Deliverer.
type Options struct {
	Store *store.Store
	URL   string // https endpoint; "" = Run does nothing
	Token string // sent as "Authorization: Bearer <token>"
	// HTTP nil = a client with a 30 s timeout. Redirects are never followed, also with a given client: the token
	// must not travel.
	HTTP *http.Client
	Log  *slog.Logger     // nil = slog.Default()
	Now  func() time.Time // nil = time.Now
}

// Deliverer posts pending hook deliveries.
type Deliverer struct {
	o         Options
	hc        *http.Client
	userAgent string
}

// New returns a Deliverer for o.
func New(o Options) *Deliverer {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	var c http.Client
	if o.HTTP != nil {
		c = *o.HTTP
	}
	if c.Timeout == 0 {
		c.Timeout = defaultTimeout
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Deliverer{
		o:         o,
		hc:        &c,
		userAgent: "radar/" + kitversion.String() + " (+https://github.com/trick77/radar)",
	}
}

// Run delivers what is due, once. It returns the first store error; a failed delivery is not an error.
//
// Source state: a pass with a failed attempt writes SourceFailed, one whose attempts all succeeded SourceOK, unless a
// delivery that failed before still waits for its retry: the state stays failing then. A pass that attempted none
// writes SourceOK only when the stored state is failing and no pending delivery has a failed attempt any more (the
// failed ones were given up), else nothing.
func (d *Deliverer) Run(ctx context.Context) error {
	if d.o.URL == "" {
		return nil
	}
	st := d.o.Store
	pending, err := st.PendingHooks(ctx)
	if err != nil {
		return err
	}
	now := d.o.Now()
	attempted, failed := 0, 0
	lastErr := ""
	for _, h := range pending {
		if cancelled(ctx) {
			return nil
		}
		if now.Sub(h.CreatedAt) >= MaxAge {
			if err := d.expire(ctx, h, now); err != nil {
				return err
			}
			continue
		}
		if h.LastAttempt != nil && now.Before(h.LastAttempt.Add(retryAfter(h.Attempts))) {
			continue
		}
		transport, postErr := d.post(ctx, h)
		if cutShort(ctx, postErr) {
			return nil
		}
		attempted++
		at := d.o.Now()
		if postErr == nil {
			if err := st.MarkHookSent(ctx, h.ID, at); err != nil {
				return err
			}
			continue
		}
		failed++
		lastErr = postErr.Error()
		d.o.Log.Warn("hook not delivered", "delivery", h.ID, "attempt", h.Attempts+1, logging.Err(postErr))
		if err := st.MarkHookFailed(ctx, h.ID, lastErr, at); err != nil {
			return err
		}
		if transport {
			break // endpoint down: the rest would fail the same way and only burn attempts
		}
	}
	if failed > 0 {
		return st.SourceFailed(ctx, Source, now, fmt.Sprintf("%d of %d deliveries failed: %s", failed, attempted,
			lastErr))
	}
	if attempted == 0 {
		state, err := st.SourceState(ctx, Source)
		if err != nil || state.ErrText == "" {
			return err
		}
	}
	n, _, err := st.FailingHooks(ctx)
	if err != nil || n > 0 {
		return err
	}
	return st.SourceOK(ctx, Source, now, "")
}

// cancelled reports whether ctx has ended: Run then stops without an error, the next pass picks up the rest.
func cancelled(ctx context.Context) bool { return ctx.Err() != nil }

// cutShort reports whether a delivery failed because ctx ended: it is no failed attempt, so it is not counted.
func cutShort(ctx context.Context, postErr error) bool { return postErr != nil && cancelled(ctx) }

// post sends one delivery; nil on a 2xx. transport reports a failure below HTTP (endpoint down, timeout). The error
// text is one line and carries neither the token nor the URL's query.
func (d *Deliverer) post(ctx context.Context, h store.HookDelivery) (transport bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.o.URL, bytes.NewReader([]byte(h.Payload)))
	if err != nil {
		return true, fmt.Errorf("bad request for %s", redact(d.o.URL))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.o.Token)
	req.Header.Set("Idempotency-Key", strconv.FormatInt(h.ID, 10))
	req.Header.Set("User-Agent", d.userAgent)
	resp, err := d.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return true, fmt.Errorf("POST %s: %w", redact(d.o.URL), err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrain))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, fmt.Errorf("status %d", resp.StatusCode)
	}
	return false, nil
}

// expire gives a delivery older than MaxAge up and writes the hook-failed activity, once.
func (d *Deliverer) expire(ctx context.Context, h store.HookDelivery, now time.Time) error {
	last := h.LastError
	if last == "" {
		last = "never tried"
	}
	text := fmt.Sprintf("Not delivered within %d hours (%d attempts): %s", int(MaxAge.Hours()), h.Attempts, last)
	if err := d.o.Store.GiveUpHook(ctx, h.ID, text, now); err != nil {
		return err
	}
	return d.o.Store.AddActivity(ctx, store.Activity{At: now, Kind: "hook-failed",
		Text: fmt.Sprintf("Hook %d not delivered within %d hours (%d attempts): %s", h.ID, int(MaxAge.Hours()),
			h.Attempts, last)})
}

// redact drops the userinfo, query and fragment of a URL for error texts.
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(bad url)"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}
