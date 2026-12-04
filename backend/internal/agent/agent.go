// Package agent is the report loop: collect what runs on the host, post it to the hub, repeat.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"

	"github.com/trick77/radar/internal/agent/client"
	"github.com/trick77/radar/internal/agent/collect"
	"github.com/trick77/radar/internal/agent/config"
	"github.com/trick77/radar/internal/agentwire"
)

// Retry backoff after a failed post: first wait, doubled per failure up to the cap.
const (
	retryFirst = time.Minute
	retryMax   = 15 * time.Minute
)

// Seams for the tests: sleep waits or reports false when ctx ends, jitter spreads the interval.
var (
	sleep  = run.Sleep
	jitter = func(d time.Duration) time.Duration {
		// ±10 %: agents started together do not post in lockstep.
		f := rand.Float64()*0.2 - 0.1 //nolint:gosec // G404: jitter spreads agents, not a secret
		return d + time.Duration(f*float64(d))
	}
)

// maxField is the longest string the hub accepts in a container field, in bytes.
const maxField = 512

// Collect builds one report. Containers holds the containers of every socket that answered (non-nil, possibly empty,
// once one answered); it is nil only when every socket failed or none is configured, so the hub keeps what it has.
// FailedSockets lists the failed sockets, whose containers the hub keeps, and Errors says why each failed.
// A container the hub would refuse is dropped with one Errors note, so it cannot block every report of the host.
// A report too large for the hub loses the containers' version variables, with one Errors note.
func Collect(ctx context.Context, cfg config.Config, runtimes []*collect.Runtime, version string) agentwire.Report {
	osID, osVer := collect.OSRelease(cfg.OSRelease)
	rep := agentwire.Report{
		Schema:       agentwire.Schema,
		AgentVersion: version,
		Host: agentwire.Host{Hostname: hostname(cfg.HostnameFile), OSID: osID, OSVersion: osVer,
			Arch: runtime.GOARCH},
	}
	var all []agentwire.Container
	var imageNotes []string
	for _, rt := range runtimes {
		cs, warnings, err := rt.Containers(ctx)
		if err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			rep.FailedSockets = append(rep.FailedSockets, rt.Socket())
			continue
		}
		imageNotes = append(imageNotes, warnings...)
		if all == nil {
			all = []agentwire.Container{}
		}
		all = append(all, cs...)
	}
	// After every socket error: the hub cuts a long Errors list, and a socket failure must outlive the image notes.
	rep.Errors = append(rep.Errors, imageNotes...)
	if all == nil {
		return rep
	}
	rep.Containers = make([]agentwire.Container, 0, len(all))
	skipped := 0
	for _, c := range all {
		c, ok := fit(c)
		if !ok {
			skipped++
			continue
		}
		rep.Containers = append(rep.Containers, c)
	}
	if skipped > 0 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("%d containers skipped: name, image or image id over %d bytes",
			skipped, maxField))
	}
	fitBody(&rep)
	return rep
}

// bodyLimit is the largest report encoding kept whole: the hub's limit less headroom for the Errors notes added here.
const bodyLimit = agentwire.MaxBody - 64<<10

// fitBody drops the version variables of every container, with one Errors note, when rep would encode larger than
// bodyLimit: the hub refuses the whole body otherwise, and the variables are the optional part.
func fitBody(rep *agentwire.Report) {
	b, err := json.Marshal(rep)
	if err != nil || len(b) <= bodyLimit {
		return
	}
	dropped := false
	for i := range rep.Containers {
		if rep.Containers[i].VersionEnv != nil {
			rep.Containers[i].VersionEnv = nil
			dropped = true
		}
	}
	if dropped {
		rep.Errors = append(rep.Errors, "version variables left out: report too large")
	}
}

// hostname is the host's name from the mounted hostname file; os.Hostname() (the container id inside a container)
// when the file is missing or empty.
func hostname(file string) string {
	if h := collect.Hostname(file); h != "" {
		return h
	}
	h, _ := os.Hostname()
	return h
}

// fit fits c to the hub's field limit: an over-long version label or repo digest is cleared, an over-long name,
// image or image id drops the container (ok false). VersionEnv passes as is: the collector already bounds it far below
// the limit.
func fit(c agentwire.Container) (agentwire.Container, bool) {
	if len(c.Name) > maxField || len(c.Image) > maxField || len(c.ImageID) > maxField {
		return c, false
	}
	if len(c.VersionLabel) > maxField {
		c.VersionLabel = ""
	}
	if slices.ContainsFunc(c.RepoDigests, func(d string) bool { return len(d) > maxField }) {
		var keep []string
		for _, d := range c.RepoDigests {
			if len(d) <= maxField {
				keep = append(keep, d)
			}
		}
		c.RepoDigests = keep
	}
	return c, true
}

// Run posts a report at once, then every cfg.Interval ±10 %. A failed post is retried after 1m, 2m, 4m … up to 15m,
// each time with a fresh collection; nothing is buffered. A hub fault, a rejected token included, never ends the
// loop: Run returns nil only when ctx ends.
func Run(ctx context.Context, cfg config.Config, post func(context.Context, agentwire.Report) error,
	collectFn func(context.Context) agentwire.Report, log *slog.Logger) error {
	var backoff time.Duration
	first, failing := true, false
	for {
		rep := collectFn(ctx)
		if ended(ctx) {
			return nil
		}
		err := post(ctx, rep)
		if ended(ctx) {
			return nil
		}
		logOutcome(log, err, first, failing, len(rep.Errors))
		first, failing = false, err != nil
		var wait time.Duration
		if err == nil {
			backoff = 0
			wait = jitter(cfg.Interval)
		} else {
			backoff = nextBackoff(backoff)
			wait = backoff
		}
		if !sleep(ctx, wait) {
			return nil
		}
	}
}

// ended reports whether ctx is done: a post cut short by shutdown is no hub fault to log or retry.
func ended(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// nextBackoff is the wait after one more failed post.
func nextBackoff(prev time.Duration) time.Duration {
	if prev == 0 {
		return retryFirst
	}
	return min(2*prev, retryMax)
}

// logOutcome logs one post. The first one is spelled out so a fresh install shows at once whether it works.
func logOutcome(log *slog.Logger, err error, first, wasFailing bool, collectErrs int) {
	unauthorized := errors.Is(err, client.ErrUnauthorized)
	switch {
	case first && err == nil:
		log.Info("first report accepted by the hub", "collect_errors", collectErrs)
	case first && unauthorized:
		log.Error("first report: hub rejected the token (AGENT_TOKEN), retrying")
	case first:
		log.Warn("first report: hub unreachable or failing, retrying", logging.Err(err))
	case err == nil && wasFailing:
		log.Info("report accepted again", "collect_errors", collectErrs)
	case err == nil:
		log.Debug("report accepted", "collect_errors", collectErrs)
	case unauthorized:
		log.Error("hub rejected the token (AGENT_TOKEN), retrying")
	default:
		log.Warn("report not accepted, retrying", logging.Err(err))
	}
}
