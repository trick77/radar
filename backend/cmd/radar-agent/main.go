// Command radar-agent reports the containers of the host's Docker/Podman sockets to the Radar hub.
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/radar/internal/agent"
	"github.com/trick77/radar/internal/agent/client"
	"github.com/trick77/radar/internal/agent/collect"
	"github.com/trick77/radar/internal/agent/config"
	"github.com/trick77/radar/internal/agentwire"
)

func main() {
	printOnly := len(os.Args) > 1 && os.Args[1] == "print"
	opts := logging.Options{LevelVar: "AGENT_LOG_LEVEL", Format: logging.ECS, Service: "radar-agent"}
	if printOnly {
		opts.Format = logging.Text // run by hand, read by a person
	}
	// First at the default level: a bad AGENT_LOG_LEVEL fails boot, and that line has the log's format too.
	_, _ = logging.Setup(opts)
	opts.Level = os.Getenv("AGENT_LOG_LEVEL")
	log, err := logging.Setup(opts)
	if err != nil {
		slog.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
	os.Exit(start(log, printOnly))
}

// start runs the report loop, or with printOnly collects once and writes the report to stdout; it returns the exit
// code.
func start(log *slog.Logger, printOnly bool) int {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		log.Error("fatal", logging.Err(err))
		return 1
	}
	runtimes := make([]*collect.Runtime, 0, len(cfg.Sockets))
	for _, s := range cfg.Sockets {
		runtimes = append(runtimes, collect.New(s))
	}
	ctx, stop := run.Context(context.Background())
	defer stop()
	collectFn := func(ctx context.Context) agentwire.Report {
		return agent.Collect(ctx, cfg, runtimes, version.String())
	}
	if printOnly {
		return printReport(collectFn(ctx), log)
	}
	log.Info("started", "url", cfg.HubURL, "sockets", cfg.Sockets, "interval", cfg.Interval)
	hub := client.New(cfg.HubURL, cfg.Token, version.String(), nil)
	if err := agent.Run(ctx, cfg, hub.Post, collectFn, log); err != nil {
		log.Error("fatal", logging.Err(err))
		return 1
	}
	log.Info("stopped")
	return 0
}

// printReport writes rep as indented JSON to stdout; the exit code is 1 when the report holds collection errors.
func printReport(rep agentwire.Report, log *slog.Logger) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		log.Error("write report", logging.Err(err))
		return 1
	}
	if len(rep.Errors) > 0 {
		return 1
	}
	return 0
}
