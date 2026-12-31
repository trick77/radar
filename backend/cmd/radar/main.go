// Command radar is the hub: the JSON API and the embedded UI.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"
	"github.com/trick77/toolkit/llmwire"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/composehook"
	"github.com/trick77/radar/internal/config"
	"github.com/trick77/radar/internal/enroll"
	"github.com/trick77/radar/internal/hook"
	"github.com/trick77/radar/internal/httpapi"
	"github.com/trick77/radar/internal/inventory"
	"github.com/trick77/radar/internal/llm"
	"github.com/trick77/radar/internal/ownhook"
	"github.com/trick77/radar/internal/poll"
	"github.com/trick77/radar/internal/registry"
	"github.com/trick77/radar/internal/source"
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
	// Run by hand: the error goes to stderr as plain text, not through the logger.
	if len(os.Args) > 1 && os.Args[1] == "host" {
		if err := hostCmd(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "radar host: %v\n", err)
			os.Exit(1)
		}
		return
	}
	notifyOnly := len(os.Args) > 1 && os.Args[1] == "notify-test"
	opts := logging.Options{LevelVar: "BACKEND_LOG_LEVEL", Format: logging.ECS, Service: "radar"}
	if notifyOnly {
		opts.Format = logging.Text // run by hand, read by a person
	}
	// First at the default level: a bad BACKEND_LOG_LEVEL fails boot, and that line has the log's format too.
	_, _ = logging.Setup(opts)
	opts.Level = os.Getenv("BACKEND_LOG_LEVEL")
	log, err := logging.Setup(opts)
	if err != nil {
		slog.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
	if notifyOnly {
		if err := notifyTest(log); err != nil {
			log.Error("notify test failed", logging.Err(err))
			os.Exit(1)
		}
		return
	}
	if err := serve(log); err != nil {
		log.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
	log.Info("stopped")
}

// channels builds the notification channels; nil when none is configured. Errors never quote a URL.
func channels(cfg config.Config) (alert.Sender, []string, error) {
	if len(cfg.NotifyURLs) == 0 {
		return nil, nil, nil
	}
	ch, err := notify.NewChannels(cfg.NotifyURLs)
	if err != nil {
		return nil, nil, fmt.Errorf("BACKEND_NOTIFY_URLS: %w", err)
	}
	return ch, ch.Labels(), nil
}

// notifyTest sends a test message through every configured channel.
func notifyTest(log *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	sender, labels, err := channels(cfg)
	if err != nil {
		return err
	}
	if err := alert.New(alert.Options{Sender: sender, Log: log}).Test(context.Background()); err != nil {
		return err
	}
	log.Info("test message sent", "channels", labels)
	return nil
}

// hostCmd runs one `radar host` verb against the hub's database.
func hostCmd(args []string) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, "app.db"))
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	return enroll.Run(ctx, st, args, os.Stdout, time.Now())
}

// llmSummariser builds the vuln text writer; nil when no model is configured or its key variable is not set.
func llmSummariser(cfg config.Config, st *store.Store, log *slog.Logger, onChange func()) (*llm.Summariser, error) {
	if cfg.LLMModel == "" {
		log.Info("no LLM model configured (BACKEND_LLM_MODEL): no vuln texts")
		return nil, nil
	}
	llmLog := log.With("area", "llm")
	chat, err := llm.FromEnv(cfg.LLMModel, llmwire.Config{Logger: llmLog})
	if err != nil {
		return nil, fmt.Errorf("BACKEND_LLM_MODEL %s: %w", cfg.LLMModel, err)
	}
	if chat == nil {
		log.Warn("LLM model configured but its LLMWIRE_* key variable is not set: no vuln texts", "model", cfg.LLMModel)
		return nil, nil
	}
	return llm.New(llm.Options{Store: st, Chat: chat, Log: llmLog, OnChange: onChange}), nil
}

// oidcDiscoveryTimeout bounds one discovery attempt: an issuer that drops packets would otherwise hang it forever.
const oidcDiscoveryTimeout = 15 * time.Second

// Retry backoff after a failed discovery, doubling from the first to the last.
const (
	oidcRetryFirst = 30 * time.Second
	oidcRetryMax   = 5 * time.Minute
)

// discoverOIDC runs one discovery against the provider.
func discoverOIDC(ctx context.Context, cfg config.Config) (*kitauth.OIDC, error) {
	discovery, cancel := context.WithTimeout(ctx, oidcDiscoveryTimeout)
	defer cancel()
	return kitauth.NewOIDC(discovery, kitauth.OIDCConfig{
		Issuer:       cfg.OIDC.Issuer,
		ClientID:     cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret,
		RedirectURL:  cfg.RedirectURL(),
		// No "groups": everyone who gets in is an admin, the claim would be requested and ignored.
		Scopes:       []string{"openid", "profile", "email"},
		CookiePrefix: "radar_",
		Secure:       true,
	})
}

// browserSignIn sets up the OIDC sign-in; the pointer stays empty when no issuer is configured. A provider down at
// start must not take Radar down with it (poller, alerts, agent reports, token sign-in): the admin token signs in
// while discovery retries in the background, and the Sign-in button appears once it succeeds. The retries stop with
// ctx; wg waits for them.
func browserSignIn(ctx context.Context, cfg config.Config, log *slog.Logger, wg *sync.WaitGroup) *atomic.Pointer[kitauth.OIDC] {
	log = log.With("area", "login")
	svc := new(atomic.Pointer[kitauth.OIDC])
	if !cfg.OIDC.Enabled() {
		log.Info("browser sign-in by admin token only")
		return svc
	}
	ready := func(s *kitauth.OIDC) {
		svc.Store(s)
		log.Info("browser sign-in by OIDC available", "issuer", cfg.OIDC.Issuer, "redirect", cfg.RedirectURL())
	}
	s, err := discoverOIDC(ctx, cfg)
	if err == nil {
		ready(s)
		return svc
	}
	log.Warn("OIDC discovery failed, admin token only until it succeeds", "issuer", cfg.OIDC.Issuer,
		logging.Err(err))
	wg.Go(func() {
		delay := oidcRetryFirst
		for {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			s, err := discoverOIDC(ctx, cfg)
			if err == nil {
				ready(s)
				return
			}
			if ctx.Err() != nil {
				return
			}
			delay = min(delay*2, oidcRetryMax)
			log.Warn("OIDC discovery failed again", "issuer", cfg.OIDC.Issuer, "retry_in", delay,
				logging.Err(err))
		}
	})
	return svc
}

func serve(log *slog.Logger) error {
	log.Info("starting")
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
	ignored, err := st.SyncWatchlist(ctx, wl, time.Now())
	if err != nil {
		return fmt.Errorf("sync watchlist: %w", err)
	}
	log.Info("watchlist synced", "count", len(wl.Products))
	if len(ignored) > 0 {
		log.Info("watchlist running ignored, versions are set in the UI", "products", ignored)
	}
	gone, err := st.DeleteUncoveredImageProducts(ctx, wl.OwnImage)
	if err != nil {
		return fmt.Errorf("own images: %w", err)
	}
	if len(gone) > 0 {
		log.Info("own image products deleted: no own_images pattern covers their image", "products", gone)
	}
	sender, labels, err := channels(cfg)
	if err != nil {
		return err
	}
	if sender == nil {
		log.Info("no notification channel configured (BACKEND_NOTIFY_URLS): alerts are stored but not sent")
	} else {
		log.Info("notification channels", "channels", labels)
	}
	secret, err := alert.LoadSecret(cfg.MuteSecret, cfg.DataDir)
	if err != nil {
		return err
	}
	alerter := alert.New(alert.Options{Store: st, Sender: sender, Log: log.With("area", "alert"),
		PublicURL: cfg.PublicURL, Secret: secret})
	ownHooks := ownhook.New(ownhook.Options{Store: st, Hook: cfg.HookURL != "", PublicURL: cfg.PublicURL})
	hooks := hook.New(hook.Options{Store: st, URL: cfg.HookURL, Token: cfg.HookToken,
		Log: log.With("area", "hook")})
	// The poller ends with the run context; stop it before the store closes, also when the server fails to start.
	var polling sync.WaitGroup
	defer func() {
		stop()
		polling.Wait()
	}()
	events := httpapi.NewHub()
	defer events.Close()
	summariser, err := llmSummariser(cfg, st, log, events.Publish)
	if err != nil {
		return err
	}
	var rc *registry.Client
	if !cfg.Offline {
		rc = registry.New(nil, cfg.RegistryAuth, "radar/"+version.String()+" (+https://github.com/trick77/radar)")
		rc.SetLogger(log.With("area", "registry"))
	}
	composeOpts := composehook.Options{Store: st, Hook: cfg.HookURL != "", PublicURL: cfg.PublicURL,
		DropAfter: cfg.HostDropAfter, Log: log.With("area", "composehook")}
	if rc != nil { // a nil *registry.Client in the interface would not be nil
		composeOpts.Registry = rc
	}
	composeHooks := composehook.New(composeOpts)
	var poller *poll.Poller
	if cfg.Offline {
		log.Info("offline: poller not started")
	} else {
		srcCfg := poll.SourceConfig{GitHubToken: cfg.GitHubToken, NVDKey: cfg.NVDKey, Registry: rc,
			Registries: map[string]string{}, Inspector: rc, OwnImage: wl.OwnImage}
		for _, p := range wl.Products {
			if p.Registry != "" {
				srcCfg.Registries[p.ID] = p.Registry
			}
		}
		poller = poll.New(poll.Options{
			Store:    st,
			Sources:  poll.NewSources(source.NewClient(nil), srcCfg),
			Network:  poll.NewNetworkSources(filepath.Join(cfg.DataDir, "feeds")),
			Log:      log.With("area", "poll"),
			Fast:     cfg.PollFast,
			Slow:     cfg.PollSlow,
			Daily:    cfg.PollDaily,
			OnChange: events.Publish,
			AfterPass: func(ctx context.Context) {
				if err := alerter.Run(ctx); err != nil && ctx.Err() == nil {
					log.Error("alerts", logging.Err(err))
				}
				if err := ownHooks.Run(ctx); err != nil && ctx.Err() == nil {
					log.Error("own-image hook", logging.Err(err))
				}
				if err := composeHooks.Run(ctx); err != nil && ctx.Err() == nil {
					log.Error("compose hook", logging.Err(err))
				}
				if err := hooks.Run(ctx); err != nil && ctx.Err() == nil {
					log.Error("hooks", logging.Err(err))
				}
				// After the alerts: the texts are display only and must never hold an alert up.
				if summariser != nil {
					if err := summariser.Run(ctx); err != nil && ctx.Err() == nil {
						log.Error("llm texts", logging.Err(err))
					}
				}
				if err := hooks.RunTexts(ctx); err != nil && ctx.Err() == nil {
					log.Error("hook texts", logging.Err(err))
				}
			},
		})
	}
	var kick func(full bool)
	if poller != nil {
		kick = poller.Kick
	}
	invOpts := inventory.Options{Store: st, Mapper: inventory.NewMapper(wl),
		Log: log.With("area", "inventory"), DropAfter: cfg.HostDropAfter, OnChange: events.Publish, Kick: kick}
	if cfg.Offline {
		log.Info("offline: image digests are not looked up at their registry")
	} else {
		invOpts.Resolver = rc
	}
	inv := inventory.New(invOpts)
	// The watchlist may have changed while the hub was down.
	if err := inv.Remap(ctx); err != nil {
		return fmt.Errorf("remap inventory: %w", err)
	}
	oidcSvc := browserSignIn(ctx, cfg, log, &polling)
	if poller != nil {
		polling.Go(func() {
			if err := poller.Run(ctx); err != nil {
				log.Error("poller stopped", logging.Err(err))
			}
		})
	}
	polling.Go(func() {
		if err := inv.Run(ctx); err != nil {
			log.Error("inventory stopped", logging.Err(err))
		}
	})
	srv := httpx.NewServer(cfg.Addr, httpapi.New(httpapi.Deps{Log: log, Dist: web.Dist(), Store: st, Secret: secret,
		Events: events, Inventory: inv, HostDropAfter: cfg.HostDropAfter, AdminToken: cfg.AdminToken,
		OIDC: oidcSvc, MCPToken: cfg.MCPToken, PublicURL: cfg.PublicURL, Kick: kick,
		TrustedProxies: cfg.TrustedProxies}))
	// An open event stream is never idle: without this, shutdown would wait out its timeout.
	srv.RegisterOnShutdown(events.Close)
	return httpx.ServeReady(ctx, srv, shutdownTimeout, func(net.Addr) { log.Info("started", "addr", cfg.Addr) })
}
