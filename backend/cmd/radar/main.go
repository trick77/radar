// Command radar is the server: the JSON API and the embedded UI.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/radar/internal/config"
	"github.com/trick77/radar/internal/httpapi"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
	"github.com/trick77/radar/web"
)

// shutdownTimeout lets in-flight requests finish on SIGTERM.
const shutdownTimeout = 5 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		cfg, err := config.Load(os.Getenv)
		if err != nil {
			os.Exit(1)
		}
		os.Exit(httpx.Healthcheck(httpx.LocalURL(cfg.Addr, "/healthz")))
	}
	// A bad BACKEND_LOG_LEVEL fails boot instead of logging at info.
	log, err := logging.Setup(logging.Options{Level: os.Getenv("BACKEND_LOG_LEVEL"), LevelVar: "BACKEND_LOG_LEVEL"})
	if err != nil {
		slog.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
	if err := serve(log); err != nil {
		log.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
}

func serve(log *slog.Logger) error {
	log.Info("starting radar", "version", version.String())
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := run.Context(context.Background())
	defer stop()
	wl, err := watch.Load(filepath.Join(cfg.ConfDir, "watchlist.yaml"))
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, "app.db"))
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Error("close store", logging.Err(err))
		}
	}()
	if err := st.SyncWatchlist(ctx, wl, time.Now()); err != nil {
		return fmt.Errorf("sync watchlist: %w", err)
	}
	log.Info("watchlist synced", "products", len(wl.Products))
	srv := httpx.NewServer(cfg.Addr, httpapi.New(log, web.Dist()))
	log.Info("listening", "addr", cfg.Addr)
	return httpx.Serve(ctx, srv, shutdownTimeout)
}
