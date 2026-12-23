package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultPort              = "8080"
	DefaultServiceName       = "actguard"
	DefaultVeriLedgerAddr    = "127.0.0.1:50051"
	DefaultVeriLedgerHTTPURL = "http://127.0.0.1:8081"
	DefaultChaosWorkerAddr   = "127.0.0.1:8082"
	DefaultChaosIdleTTL      = 5 * time.Minute
	DefaultLeaseTTL          = 30 * time.Second
	DefaultMaxInflightChaos  = 2
	DefaultOTLPTimeout       = 2 * time.Second
	StripeTestSecretPrefix   = "whsec_test_"
)

// Config holds validated runtime configuration for the ActGuard control plane.
type Config struct {
	ListenAddr          string
	DatabaseURL         string
	OriginSecret        string
	SandboxMode         bool
	IdleReaper          bool
	JWKSURL             string
	JWTIssuer           string
	JWTAudience         string
	StripeWebhookSecret string
	VeriLedgerAddr        string
	VeriLedgerBin         string
	VeriLedgerHTTPURL     string
	VeriLedgerDatabaseURL string
	ChaosWorkerPy       string
	ChaosWorkerCmd      string
	ChaosWorkerDir      string
	ChaosWorkerAddr     string
	ChaosEngineURL      string
	ChaosIdleTTL        time.Duration
	OTLPEndpoint        string
	OTLPHeaders         map[string]string
	ServiceName         string
	WorkerID            string
	LeaseTTL            time.Duration
	MaxInflightChaos    int
}

// LoadFromEnv loads configuration from process environment variables and validates all invariants.
func LoadFromEnv() (Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup loads configuration using an injected env lookup function (test-friendly).
func LoadFromLookup(lookup func(string) (string, bool)) (Config, error) {
	get := func(key string) string {
		if v, ok := lookup(key); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}

	port := get("PORT")
	if port == "" {
		port = DefaultPort
	}
	listenAddr := get("ACTGUARD_LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":" + port
	}

	dbURL := get("ACTGUARD_DATABASE_URL")
	if dbURL == "" {
		dbURL = get("DATABASE_URL")
	}

	sandboxMode := false
	if raw, ok := lookup("ACTGUARD_SANDBOX_MODE"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return Config{}, fmt.Errorf("invalid ACTGUARD_SANDBOX_MODE %q: %w", raw, err)
		}
		sandboxMode = parsed
	}

	idleReaper := false
	if raw, ok := lookup("ACTGUARD_IDLE_REAPER"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return Config{}, fmt.Errorf("invalid ACTGUARD_IDLE_REAPER %q: %w", raw, err)
		}
		idleReaper = parsed
	}

	workerID := get("ACTGUARD_WORKER_ID")
	if workerID == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			workerID = h
		} else {
			workerID = "actguard-worker-1"
		}
	}

	leaseTTL := DefaultLeaseTTL
	if raw := get("ACTGUARD_LEASE_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid ACTGUARD_LEASE_TTL %q", raw)
		}
		leaseTTL = d
	}

	maxChaos := DefaultMaxInflightChaos
	if raw := get("ACTGUARD_MAX_INFLIGHT_CHAOS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid ACTGUARD_MAX_INFLIGHT_CHAOS %q", raw)
		}
		maxChaos = n
	}

	veriledgerAddr := get("ACTGUARD_VERILEDGER_ADDR")
	if veriledgerAddr == "" {
		veriledgerAddr = DefaultVeriLedgerAddr
	}

	veriledgerBin := get("ACTGUARD_VERILEDGER_BIN")
	veriledgerDBURL := get("ACTGUARD_VERILEDGER_DATABASE_URL")
	if veriledgerDBURL == "" {
		veriledgerDBURL = get("VERILEDGER_DATABASE_URL")
	}
	veriledgerHTTPURL := get("ACTGUARD_VERILEDGER_HTTP_URL")
	if veriledgerHTTPURL == "" {
		veriledgerHTTPURL = get("VERILEDGER_HTTP_URL")
	}
	if veriledgerHTTPURL == "" && veriledgerBin != "" {
		veriledgerHTTPURL = DefaultVeriLedgerHTTPURL
	}
	veriledgerHTTPURL = normalizeHTTPURL(veriledgerHTTPURL)

	chaosAddr := get("ACTGUARD_CHAOS_WORKER_ADDR")
	if chaosAddr == "" {
		chaosAddr = DefaultChaosWorkerAddr
	}

	chaosWorkerPy := get("ACTGUARD_CHAOS_WORKER_PY")
	if chaosWorkerPy == "" {
		chaosWorkerPy = get("CHAOS_WORKER_PY")
	}
	chaosWorkerCmd := get("ACTGUARD_CHAOS_WORKER_CMD")
	if chaosWorkerCmd == "" {
		chaosWorkerCmd = get("CHAOS_ENGINE_CMD")
	}
	chaosWorkerDir := get("ACTGUARD_CHAOS_WORKER_DIR")
	if chaosWorkerDir == "" {
		chaosWorkerDir = get("CHAOS_ENGINE_DIR")
	}
	chaosEngineURL := get("ACTGUARD_CHAOS_ENGINE_URL")
	if chaosEngineURL == "" {
		chaosEngineURL = get("CHAOS_ENGINE_URL")
	}
	if chaosEngineURL == "" && (chaosWorkerPy != "" || chaosWorkerCmd != "") {
		chaosEngineURL = "http://" + chaosAddr
	}
	chaosEngineURL = normalizeHTTPURL(chaosEngineURL)

	chaosIdleTTL := DefaultChaosIdleTTL
	rawIdle := get("ACTGUARD_CHAOS_IDLE_TTL")
	if rawIdle == "" {
		rawIdle = get("CHAOS_IDLE_TTL")
	}
	if rawIdle != "" {
		d, err := time.ParseDuration(rawIdle)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid ACTGUARD_CHAOS_IDLE_TTL %q", rawIdle)
		}
		chaosIdleTTL = d
	}

	originSecret := get("ACTGUARD_ORIGIN_SECRET")
	if originSecret == "" {
		originSecret = get("ORIGIN_SECRET")
	}

	serviceName := get("ACTGUARD_SERVICE_NAME")
	if serviceName == "" {
		serviceName = DefaultServiceName
	}

	cfg := Config{
		ListenAddr:          listenAddr,
		DatabaseURL:         dbURL,
		OriginSecret:        originSecret,
		SandboxMode:         sandboxMode,
		IdleReaper:          idleReaper,
		JWKSURL:             get("ACTGUARD_JWKS_URL"),
		JWTIssuer:           get("ACTGUARD_JWT_ISSUER"),
		JWTAudience:         get("ACTGUARD_JWT_AUDIENCE"),
		StripeWebhookSecret: get("ACTGUARD_STRIPE_WEBHOOK_SECRET"),
		VeriLedgerAddr:        veriledgerAddr,
		VeriLedgerBin:         veriledgerBin,
		VeriLedgerHTTPURL:     veriledgerHTTPURL,
		VeriLedgerDatabaseURL: veriledgerDBURL,
		ChaosWorkerPy:       chaosWorkerPy,
		ChaosWorkerCmd:      chaosWorkerCmd,
		ChaosWorkerDir:      chaosWorkerDir,
		ChaosWorkerAddr:     chaosAddr,
		ChaosEngineURL:      chaosEngineURL,
		ChaosIdleTTL:        chaosIdleTTL,
		OTLPEndpoint:        get("OTEL_EXPORTER_OTLP_ENDPOINT"),
		OTLPHeaders:         parseOTLPHeaders(get("OTEL_EXPORTER_OTLP_HEADERS")),
		ServiceName:         serviceName,
		WorkerID:            workerID,
		LeaseTTL:            leaseTTL,
		MaxInflightChaos:    maxChaos,
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces fail-closed security invariants.
func (c Config) Validate() error {
	if c.StripeWebhookSecret != "" && !strings.HasPrefix(c.StripeWebhookSecret, StripeTestSecretPrefix) {
		return errors.New("ACTGUARD_STRIPE_WEBHOOK_SECRET must carry prefix whsec_test_; live or non-test secrets are rejected")
	}
	if !c.SandboxMode {
		var missing []string
		if c.JWKSURL == "" {
			missing = append(missing, "ACTGUARD_JWKS_URL")
		}
		if c.JWTIssuer == "" {
			missing = append(missing, "ACTGUARD_JWT_ISSUER")
		}
		if c.JWTAudience == "" {
			missing = append(missing, "ACTGUARD_JWT_AUDIENCE")
		}
		if len(missing) > 0 {
			return fmt.Errorf("ACTGUARD_SANDBOX_MODE is false (fail-closed): missing required OIDC config: %s", strings.Join(missing, ", "))
		}
	}
	if c.LeaseTTL <= 0 {
		return errors.New("LeaseTTL must be positive")
	}
	if c.MaxInflightChaos <= 0 {
		return errors.New("MaxInflightChaos must be positive")
	}
	return nil
}

func normalizeHTTPURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		return "http://" + trimmed
	}
	return trimmed
}

func parseOTLPHeaders(raw string) map[string]string {
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" {
			out[k] = v
		}
	}
	return out
}
