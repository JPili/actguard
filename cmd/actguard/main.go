package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/JPili/actguard/internal/api"
	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/chaos"
	"github.com/JPili/actguard/internal/config"
	"github.com/JPili/actguard/internal/mcp"
	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
	"github.com/JPili/actguard/internal/supervisor"
	"github.com/JPili/actguard/internal/veriledger"
	"github.com/JPili/actguard/internal/webhook"
)

func main() {
	supervisor.ApplyRuntimeDefaults()

	subcmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcmd = args[0]
		args = args[1:]
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var exitCode int
	switch subcmd {
	case "serve":
		exitCode = runServe(args, logger)
	case "mcp-proxy":
		exitCode = runMCPProxy(args, logger)
	case "health":
		exitCode = runHealth(args)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected: serve | mcp-proxy | health)\n", subcmd)
		exitCode = 2
	}
	os.Exit(exitCode)
}

func runServe(args []string, logger *slog.Logger) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		logger.Error("configuration validation failed", "err", err)
		return 1
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	var st store.Store
	if cfg.DatabaseURL != "" {
		pg, err := store.NewPgStore(ctx, cfg.DatabaseURL)
		if err != nil {
			logger.Error("postgres pool init failed", "err", err)
			return 1
		}
		defer pg.Close()
		st = pg
	} else {
		if !cfg.SandboxMode {
			logger.Error("ACTGUARD_DATABASE_URL is required when ACTGUARD_SANDBOX_MODE=false")
			return 1
		}
		logger.Warn("ACTGUARD_DATABASE_URL unset in sandbox mode; running with in-memory store")
		st = store.NewMemStore()
	}

	if setter, ok := st.(interface{ SetIdleReaper(bool) }); ok {
		setter.SetIdleReaper(cfg.IdleReaper)
	}

	exp := otel.NewExporter(otel.Config{
		ServiceName:  cfg.ServiceName,
		OTLPEndpoint: cfg.OTLPEndpoint,
		OTLPHeaders:  cfg.OTLPHeaders,
		Sink:         st,
	})
	exp.Start()

	sup := supervisor.New(supervisor.Options{
		ListenAddr:            cfg.ListenAddr,
		OriginSecret:          cfg.OriginSecret,
		VeriLedgerBin:         cfg.VeriLedgerBin,
		VeriLedgerDatabaseURL: cfg.VeriLedgerDatabaseURL,
		ChaosWorkerPy:         cfg.ChaosWorkerPy,
		ChaosWorkerCmd:        cfg.ChaosWorkerCmd,
		ChaosWorkerDir:        cfg.ChaosWorkerDir,
		ChaosWorkerAddr:       cfg.ChaosWorkerAddr,
		ChaosIdleTTL:          cfg.ChaosIdleTTL,
		ShutdownGrace:         supervisor.DefaultShutdownGrace,
		Logger:                logger,
		Flusher:               exp,
	})

	vl := veriledger.NewClient(cfg.VeriLedgerAddr, logger)
	mcpSrv := mcp.NewServer(st, exp, cfg.WorkerID, cfg.LeaseTTL)
	wh := webhook.NewHandler(cfg.StripeWebhookSecret, st, exp, cfg.WorkerID)
	chaosEng := chaos.NewEngine(st, exp, mcpSrv, cfg.StripeWebhookSecret, cfg.WorkerID, cfg.MaxInflightChaos, sup)
	verifier := auth.NewVerifier(auth.VerifierConfig{
		SandboxMode: cfg.SandboxMode,
		JWKSURL:     cfg.JWKSURL,
		Issuer:      cfg.JWTIssuer,
		Audience:    cfg.JWTAudience,
	})

	handler := api.NewHandler(api.Dependencies{
		Store:             st,
		Auth:              verifier,
		OriginSecret:      cfg.OriginSecret,
		Webhook:           wh,
		MCP:               mcpSrv,
		Chaos:             chaosEng,
		VeriLedger:        vl,
		OTel:              exp,
		Logger:            logger,
		WorkerID:          cfg.WorkerID,
		VeriLedgerHTTPURL: cfg.VeriLedgerHTTPURL,
		ChaosEngineURL:    cfg.ChaosEngineURL,
		ChaosStarter:      sup,
	})

	// Background stale-lease reaper loop (disabled by default via ACTGUARD_IDLE_REAPER=false
	// so Neon DB scales to zero cleanly; lazy reaping runs on store operations instead).
	if cfg.IdleReaper {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					reapCtx, rCancel := context.WithTimeout(ctx, 2*time.Second)
					if n, err := st.ReapExpiredLeases(reapCtx, cfg.WorkerID); err == nil && n > 0 {
						logger.Info("reaped expired action leases", "count", n)
					}
					rCancel()
				}
			}
		}()
	}

	err = sup.Run(ctx, handler, func(addr string) {
		logger.Info("actguard control plane listening", "addr", addr, "sandbox_mode", cfg.SandboxMode)
	})
	if err != nil {
		logger.Error("supervisor exited with error", "err", err)
		return 1
	}
	return 0
}

func runMCPProxy(args []string, logger *slog.Logger) int {
	fs := flag.NewFlagSet("mcp-proxy", flag.ContinueOnError)
	targetURL := fs.String("url", os.Getenv("ACTGUARD_MCP_URL"), "Streamable HTTP MCP endpoint URL")
	role := fs.String("role", "operator", "Sandbox role header when proxying in sandbox mode")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	if *targetURL != "" {
		return bridgeStdioToHTTP(ctx, *targetURL, *role)
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		// Allow local stdio inspection in sandbox fallback if OIDC env not set.
		cfg = config.Config{
			SandboxMode: true,
			ServiceName: config.DefaultServiceName,
			WorkerID:    "actguard-mcp-stdio",
			LeaseTTL:    config.DefaultLeaseTTL,
			DatabaseURL: os.Getenv("ACTGUARD_DATABASE_URL"),
		}
	}

	var st store.Store
	if cfg.DatabaseURL != "" {
		pg, err := store.NewPgStore(ctx, cfg.DatabaseURL)
		if err != nil {
			logger.Error("postgres pool init failed", "err", err)
			return 1
		}
		defer pg.Close()
		st = pg
	} else {
		st = store.NewMemStore()
	}

	if setter, ok := st.(interface{ SetIdleReaper(bool) }); ok {
		setter.SetIdleReaper(cfg.IdleReaper)
	}

	exp := otel.NewExporter(otel.Config{ServiceName: cfg.ServiceName, Sink: st})
	exp.Start()
	defer func() {
		fCtx, fCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = exp.Close(fCtx)
		fCancel()
	}()

	srv := mcp.NewServer(st, exp, cfg.WorkerID, cfg.LeaseTTL)
	if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout, cfg.WorkerID); err != nil {
		logger.Error("mcp stdio proxy failed", "err", err)
		return 1
	}
	return 0
}

func bridgeStdioToHTTP(ctx context.Context, url, role string) int {
	client := &http.Client{Timeout: 10 * time.Second}
	originSecret := os.Getenv("ACTGUARD_ORIGIN_SECRET")
	bearer := os.Getenv("ACTGUARD_BEARER_TOKEN")

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), mcp.MaxMCPBodyBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewBufferString(line))
		if err != nil {
			return 1
		}
		req.Header.Set("Content-Type", "application/json")
		if originSecret != "" {
			req.Header.Set("X-Origin-Secret", originSecret)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		} else if role != "" {
			req.Header.Set("X-Sandbox-Role", role)
		}

		resp, err := client.Do(req)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stdout, "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":%q}}\n", err.Error())
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		trimmed := strings.TrimSpace(string(body))
		if trimmed != "" {
			_, _ = fmt.Fprintln(os.Stdout, trimmed)
		}
	}
	if err := scanner.Err(); err != nil {
		return 1
	}
	return 0
}

func runHealth(args []string) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	port := os.Getenv("PORT")
	if port == "" {
		port = config.DefaultPort
	}
	healthURL := fs.String("url", "http://127.0.0.1:"+port+"/healthz", "ActGuard healthz URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *healthURL, nil)
	if err != nil {
		return 1
	}
	if sec := os.Getenv("ACTGUARD_ORIGIN_SECRET"); sec != "" {
		req.Header.Set("X-Origin-Secret", sec)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
