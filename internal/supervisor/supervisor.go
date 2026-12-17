package supervisor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultMemoryLimitBytes int64 = 140 * 1024 * 1024 // 140 MiB
	DefaultGCPercent        int   = 50
	DefaultShutdownGrace          = 5 * time.Second
)

// ApplyRuntimeDefaults enforces GOMEMLIMIT=140MiB and GOGC=50 if not explicitly overridden.
func ApplyRuntimeDefaults() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(DefaultMemoryLimitBytes)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(DefaultGCPercent)
	}
}

// ReadRSSBytes reads current VmRSS from /proc/self/status (Linux), falling back to 0 on other OSes.
func ReadRSSBytes() int64 {
	return readProcStatusKB("VmRSS:") * 1024
}

// ReadVmHWMBytes reads peak RSS (VmHWM) from /proc/self/status (Linux).
func ReadVmHWMBytes() int64 {
	return readProcStatusKB("VmHWM:") * 1024
}

func readProcStatusKB(prefix string) int64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, prefix) {
			fields := strings.Fields(strings.TrimPrefix(line, prefix))
			if len(fields) >= 1 {
				kb, err := strconv.ParseInt(fields[0], 10, 64)
				if err == nil {
					return kb
				}
			}
			return 0
		}
	}
	return 0
}

// Flusher flushes buffered telemetry on graceful shutdown.
type Flusher interface {
	Close(ctx context.Context) error
}

// Options configures PID 1 supervision, signal handling, and optional child processes.
type Options struct {
	ListenAddr      string
	VeriLedgerBin   string
	ChaosWorkerPy   string
	ChaosWorkerAddr string
	ShutdownGrace   time.Duration
	Logger          *slog.Logger
	Flusher         Flusher
}

// Supervisor manages HTTP server lifecycle, PID 1 reaping, and optional child hooks.
type Supervisor struct {
	opts   Options
	logger *slog.Logger

	mu           sync.Mutex
	veriledger   *exec.Cmd
	chaosCmd     *exec.Cmd
	chaosStarted bool
	readyAddr    string
}

// New creates a Supervisor.
func New(opts Options) *Supervisor {
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = DefaultShutdownGrace
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Supervisor{
		opts:   opts,
		logger: opts.Logger,
	}
}

// EnsureChaosWorker single-flight lazy-spawns the optional FastAPI chaos worker if configured.
func (s *Supervisor) EnsureChaosWorker(ctx context.Context) (string, bool) {
	if s.opts.ChaosWorkerPy == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.chaosStarted && s.chaosCmd != nil && s.chaosCmd.Process != nil {
		return s.opts.ChaosWorkerAddr, true
	}

	host, port, err := net.SplitHostPort(s.opts.ChaosWorkerAddr)
	if err != nil {
		host = "127.0.0.1"
		port = "8082"
	}
	py := os.Getenv("PYTHON_BIN")
	if py == "" {
		py = "python3"
	}
	cmd := exec.Command(py, s.opts.ChaosWorkerPy, "--host", host, "--port", port)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		s.logger.Warn("failed to lazy-spawn chaos worker; falling back to Go simulation", "err", err)
		return "", false
	}
	s.chaosCmd = cmd
	s.chaosStarted = true

	// Wait briefly (up to 1.5s) for socket readiness without failing hard.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return s.opts.ChaosWorkerAddr, true
		default:
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return s.opts.ChaosWorkerAddr, true
}

// Run binds the TCP listener immediately (<15ms readiness), starts optional veriledger hook,
// traps SIGTERM/SIGINT, drains within ShutdownGrace, flushes OTel, and reaps children.
func (s *Supervisor) Run(ctx context.Context, handler http.Handler, onReady func(addr string)) error {
	ApplyRuntimeDefaults()

	ln, err := net.Listen("tcp", s.opts.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.opts.ListenAddr, err)
	}

	s.mu.Lock()
	s.readyAddr = ln.Addr().String()
	s.mu.Unlock()

	if onReady != nil {
		onReady(ln.Addr().String())
	}

	if s.opts.VeriLedgerBin != "" {
		s.startVeriLedger()
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	sigCtx, stopSig := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()

	reapStop := make(chan struct{})
	if os.Getpid() == 1 {
		go s.reapLoop(reapStop)
	}

	select {
	case serveErr := <-errCh:
		close(reapStop)
		s.shutdown(srv)
		return serveErr
	case <-sigCtx.Done():
		close(reapStop)
		s.shutdown(srv)
		return <-errCh
	}
}

func (s *Supervisor) shutdown(srv *http.Server) {
	drainCtx, cancel := context.WithTimeout(context.Background(), s.opts.ShutdownGrace)
	defer cancel()

	if err := srv.Shutdown(drainCtx); err != nil {
		s.logger.Warn("http graceful drain error", "err", err)
		_ = srv.Close()
	}
	if s.opts.Flusher != nil {
		flushCtx, fCancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := s.opts.Flusher.Close(flushCtx); err != nil {
			s.logger.Warn("otel flush error during shutdown", "err", err)
		}
		fCancel()
	}

	s.stopChild(&s.veriledger)
	s.stopChild(&s.chaosCmd)
	reapChildren()
}

func (s *Supervisor) startVeriLedger() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := exec.Command(s.opts.VeriLedgerBin)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		s.logger.Warn("veriledger child failed to start; running standalone", "bin", s.opts.VeriLedgerBin, "err", err)
		return
	}
	s.veriledger = cmd
}

func (s *Supervisor) stopChild(slot **exec.Cmd) {
	s.mu.Lock()
	cmd := *slot
	*slot = nil
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		_ = cmd.Process.Kill()
		<-done
	}
}

func (s *Supervisor) reapLoop(stop <-chan struct{}) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGCHLD)
	defer signal.Stop(ch)
	for {
		select {
		case <-stop:
			reapChildren()
			return
		case <-ch:
			reapChildren()
		}
	}
}

func reapChildren() {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			break
		}
	}
}
