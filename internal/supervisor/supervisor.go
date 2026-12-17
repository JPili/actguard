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
	DefaultChaosIdleTTL           = 5 * time.Minute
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
	ListenAddr            string
	OriginSecret          string
	VeriLedgerBin         string
	VeriLedgerDatabaseURL string
	ChaosWorkerPy         string
	ChaosWorkerCmd        string
	ChaosWorkerDir        string
	ChaosWorkerAddr       string
	ChaosIdleTTL          time.Duration
	ShutdownGrace         time.Duration
	Logger                *slog.Logger
	Flusher               Flusher
}

// Supervisor manages HTTP server lifecycle, PID 1 reaping, and optional child hooks.
type Supervisor struct {
	opts   Options
	logger *slog.Logger

	mu                 sync.Mutex
	veriledger         *exec.Cmd
	veriledgerWaitDone chan struct{}
	chaosCmd           *exec.Cmd
	chaosWaitDone      chan struct{}
	chaosStarted       bool
	chaosLastUsed      time.Time
	chaosIdleTimer     *time.Timer
	readyAddr          string
}

// New creates a Supervisor.
func New(opts Options) *Supervisor {
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = DefaultShutdownGrace
	}
	if opts.ChaosIdleTTL == 0 {
		opts.ChaosIdleTTL = DefaultChaosIdleTTL
	}
	if opts.ChaosWorkerAddr == "" {
		opts.ChaosWorkerAddr = "127.0.0.1:8082"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Supervisor{
		opts:   opts,
		logger: opts.Logger,
	}
}

// ChaosWorkerRunning reports whether the lazy-spawned chaos worker child is currently active.
func (s *Supervisor) ChaosWorkerRunning() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chaosStarted && s.chaosCmd != nil && s.chaosCmd.Process != nil
}

// EnsureChaosWorker single-flight lazy-spawns the optional Python chaos worker / chaos-engine
// if configured, refreshing its idle-reap deadline on every call.
func (s *Supervisor) EnsureChaosWorker(ctx context.Context) (string, bool) {
	if s == nil || (s.opts.ChaosWorkerCmd == "" && s.opts.ChaosWorkerPy == "") {
		return "", false
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.chaosLastUsed = time.Now()
	if s.chaosStarted && s.chaosCmd != nil && s.chaosCmd.Process != nil {
		s.resetChaosIdleTimerLocked()
		return s.opts.ChaosWorkerAddr, true
	}

	host, port, err := net.SplitHostPort(s.opts.ChaosWorkerAddr)
	if err != nil {
		host = "127.0.0.1"
		port = "8082"
	}

	var cmd *exec.Cmd
	if s.opts.ChaosWorkerCmd != "" {
		parts := strings.Fields(s.opts.ChaosWorkerCmd)
		if len(parts) == 0 {
			return "", false
		}
		cmd = exec.Command(parts[0], parts[1:]...)
	} else {
		py := os.Getenv("PYTHON_BIN")
		if py == "" {
			py = "python3"
		}
		cmd = exec.Command(py, "-B", s.opts.ChaosWorkerPy, "--host", host, "--port", port)
	}
	cmd.Env = s.chaosChildEnv(os.Environ())
	if s.opts.ChaosWorkerDir != "" {
		cmd.Dir = s.opts.ChaosWorkerDir
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		s.logger.Warn("failed to lazy-spawn chaos worker; falling back to Go simulation", "err", err)
		return "", false
	}

	waitDone := make(chan struct{})
	s.chaosCmd = cmd
	s.chaosWaitDone = waitDone
	s.chaosStarted = true
	s.chaosLastUsed = time.Now()

	go func(c *exec.Cmd, done chan struct{}) {
		_ = c.Wait()
		close(done)
		s.mu.Lock()
		if s.chaosCmd == c {
			s.chaosCmd = nil
			s.chaosStarted = false
			s.chaosWaitDone = nil
			if s.chaosIdleTimer != nil {
				s.chaosIdleTimer.Stop()
				s.chaosIdleTimer = nil
			}
		}
		s.mu.Unlock()
	}(cmd, waitDone)

	s.resetChaosIdleTimerLocked()

	// Wait briefly (up to 3.5s) for socket readiness without failing hard on cold start.
	deadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return s.opts.ChaosWorkerAddr, true
		case <-waitDone:
			return "", false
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

func (s *Supervisor) resetChaosIdleTimerLocked() {
	if s.opts.ChaosIdleTTL <= 0 {
		return
	}
	if s.chaosIdleTimer != nil {
		s.chaosIdleTimer.Stop()
	}
	s.chaosIdleTimer = time.AfterFunc(s.opts.ChaosIdleTTL, func() {
		s.reapIdleChaosWorker()
	})
}

func (s *Supervisor) reapIdleChaosWorker() {
	s.mu.Lock()
	if !s.chaosStarted || s.chaosCmd == nil {
		s.mu.Unlock()
		return
	}
	idleFor := time.Since(s.chaosLastUsed)
	if idleFor < s.opts.ChaosIdleTTL {
		remaining := s.opts.ChaosIdleTTL - idleFor
		if s.chaosIdleTimer != nil {
			s.chaosIdleTimer.Stop()
		}
		s.chaosIdleTimer = time.AfterFunc(remaining, func() {
			s.reapIdleChaosWorker()
		})
		s.mu.Unlock()
		return
	}
	cmd := s.chaosCmd
	done := s.chaosWaitDone
	s.chaosCmd = nil
	s.chaosStarted = false
	s.chaosWaitDone = nil
	if s.chaosIdleTimer != nil {
		s.chaosIdleTimer.Stop()
		s.chaosIdleTimer = nil
	}
	s.mu.Unlock()

	s.logger.Info("reaping idle chaos worker to reclaim container memory", "idle_for", idleFor.String())
	terminateCmd(cmd, done)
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

	s.mu.Lock()
	if s.chaosIdleTimer != nil {
		s.chaosIdleTimer.Stop()
		s.chaosIdleTimer = nil
	}
	vlCmd := s.veriledger
	vlDone := s.veriledgerWaitDone
	s.veriledger = nil
	s.veriledgerWaitDone = nil

	chaosCmd := s.chaosCmd
	chaosDone := s.chaosWaitDone
	s.chaosCmd = nil
	s.chaosStarted = false
	s.chaosWaitDone = nil
	s.mu.Unlock()

	terminateCmd(vlCmd, vlDone)
	terminateCmd(chaosCmd, chaosDone)
	reapChildren()
}

func (s *Supervisor) veriledgerChildEnv(base []string) []string {
	overrides := map[string]string{
		"ORIGIN_SECRET":        s.opts.OriginSecret,
		"ORIGIN_SHARED_SECRET": s.opts.OriginSecret,
	}
	vlDB := strings.TrimSpace(s.opts.VeriLedgerDatabaseURL)
	if vlDB == "" {
		for _, entry := range base {
			if k, v, ok := strings.Cut(entry, "="); ok && k == "VERILEDGER_DATABASE_URL" {
				vlDB = strings.TrimSpace(v)
				break
			}
		}
	}
	if vlDB != "" {
		overrides["DATABASE_URL"] = vlDB
		overrides["VERILEDGER_DATABASE_URL"] = vlDB
	}
	return mergeEnv(base, overrides)
}

func (s *Supervisor) chaosChildEnv(base []string) []string {
	return mergeEnv(base, map[string]string{
		"PYTHONDONTWRITEBYTECODE": "1",
		"ORIGIN_SECRET":           s.opts.OriginSecret,
	})
}

func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		if k, _, ok := strings.Cut(entry, "="); ok {
			if _, overridden := overrides[k]; overridden {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func (s *Supervisor) startVeriLedger() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := exec.Command(s.opts.VeriLedgerBin)
	cmd.Env = s.veriledgerChildEnv(os.Environ())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		s.logger.Warn("veriledger child failed to start; running standalone", "bin", s.opts.VeriLedgerBin, "err", err)
		return
	}
	waitDone := make(chan struct{})
	s.veriledger = cmd
	s.veriledgerWaitDone = waitDone
	go func(c *exec.Cmd, done chan struct{}) {
		err := c.Wait()
		close(done)
		s.mu.Lock()
		if s.veriledger == c {
			s.veriledger = nil
			s.veriledgerWaitDone = nil
		}
		s.mu.Unlock()
		if err != nil {
			s.logger.Warn("veriledger child exited", "bin", s.opts.VeriLedgerBin, "err", err)
		}
	}(cmd, waitDone)
}

func terminateCmd(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if done == nil {
		fallback := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(fallback)
		}()
		done = fallback
	}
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
