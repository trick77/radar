package httpapi

import (
	"net/http"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/sse"
)

const (
	// maxStreams caps the open event streams: the route is public and a stream outlives any request limit.
	maxStreams = 256
	// pingInterval is the silence after which a stream gets a comment line, so proxies keep it open.
	pingInterval = 25 * time.Second
	// streamsFullRetry is the Retry-After of a refused stream.
	streamsFullRetry = 30 * time.Second
)

// Hub tells every open event stream that data changed. Changes coalesce: a stream that has not sent the last one
// yet gets one event, not several.
type Hub struct {
	h *sse.Hub[struct{}]
}

// NewHub returns an empty hub.
func NewHub() *Hub {
	return &Hub{h: sse.NewHub[struct{}](sse.HubOptions{Buffer: 1, Max: maxStreams})}
}

// Publish tells every open stream that data changed. It never blocks.
func (h *Hub) Publish() { h.h.PublishLatest(struct{}{}) }

// Close ends every open stream and refuses new ones; mount it on the server's shutdown.
func (h *Hub) Close() { h.h.Close() }

// events answers GET /api/v1/events: a server-sent event stream with an event "change" (data {}) after each change.
func (a *api) events(w http.ResponseWriter, r *http.Request) {
	ch, cancel, ok := a.d.Events.h.Subscribe("")
	if !ok {
		httpx.SetRetryAfter(w, streamsFullRetry)
		httpx.WriteError(w, http.StatusServiceUnavailable, "too many event streams")
		return
	}
	defer cancel()
	// kit's middleware writers flush through, so Open only fails on a failed flush after the 200: nothing to answer.
	sw, err := sse.Open(w)
	if err != nil {
		return
	}
	defer sw.Close()
	sw.Heartbeat(pingInterval)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sw.Done():
			return
		case _, open := <-ch:
			if !open || sw.Send("change", "{}") != nil {
				return
			}
		}
	}
}
