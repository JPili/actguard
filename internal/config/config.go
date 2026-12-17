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
	DefaultChaosWorkerAddr   = "127.0.0.1:8082"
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
	JWKSURL             string
	JWTIssuer           string
	JWTAudience         string
	StripeWebhookSecret string
	VeriLedgerAddr      string
	VeriLedgerBin       string
	ChaosWorkerPy       string
	ChaosWorkerAddr     string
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

	chaosAddr := get("ACTGUARD_CHAOS_WORKER_ADDR")
	if chaosAddr == "" {
		chaosAddr = DefaultChaosWorkerAddr
	}

	serviceName := get("ACTGUARD_SERVICE_NAME")
	if serviceName == "" {
		serviceName = DefaultServiceName
	}

	cfg := Config{
		ListenAddr:          listenAddr,
		DatabaseURL:         dbURL,
		OriginSecret:        get("ACTGUARD_ORIGIN_SECRET"),
		SandboxMode:         sandboxMode,
		JWKSURL:             get("ACTGUARD_JWKS_URL"),
		JWTIssuer:           get("ACTGUARD_JWT_ISSUER"),
		JWTAudience:         get("ACTGUARD_JWT_AUDIENCE"),
		StripeWebhookSecret: get("ACTGUARD_STRIPE_WEBHOOK_SECRET"),
		VeriLedgerAddr:      veriledgerAddr,
		VeriLedgerBin:       get("ACTGUARD_VERILEDGER_BIN"),
		ChaosWorkerPy:       get("ACTGUARD_CHAOS_WORKER_PY"),
		ChaosWorkerAddr:     chaosAddr,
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
