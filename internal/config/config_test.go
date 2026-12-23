package config

import (
	"strings"
	"testing"
)

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestDefaultFailClosedRequiresOIDC(t *testing.T) {
	_, err := LoadFromLookup(mapLookup(map[string]string{}))
	if err == nil {
		t.Fatal("expected fail-closed error when ACTGUARD_SANDBOX_MODE is unset/false and OIDC vars are missing")
	}
	for _, want := range []string{"ACTGUARD_JWKS_URL", "ACTGUARD_JWT_ISSUER", "ACTGUARD_JWT_AUDIENCE"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected error to mention %s, got: %v", want, err)
		}
	}
}

func TestValidFailClosedConfig(t *testing.T) {
	cfg, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_JWKS_URL":              "https://issuer.example/.well-known/jwks.json",
		"ACTGUARD_JWT_ISSUER":            "https://issuer.example/",
		"ACTGUARD_JWT_AUDIENCE":          "actguard-api",
		"ACTGUARD_STRIPE_WEBHOOK_SECRET": "whsec_test_abc123",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.SandboxMode {
		t.Fatal("expected SandboxMode to default to false")
	}
	if cfg.IdleReaper {
		t.Fatal("expected IdleReaper to default to false")
	}
	if cfg.ListenAddr != ":8080" {
		t.Fatalf("expected :8080, got %s", cfg.ListenAddr)
	}
}

func TestIdleReaperConfigParsing(t *testing.T) {
	cfgTrue, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_SANDBOX_MODE": "true",
		"ACTGUARD_IDLE_REAPER":  "true",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfgTrue.IdleReaper {
		t.Fatal("expected IdleReaper true when ACTGUARD_IDLE_REAPER=true")
	}

	if _, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_SANDBOX_MODE": "true",
		"ACTGUARD_IDLE_REAPER":  "notabool",
	})); err == nil {
		t.Fatal("expected error for invalid ACTGUARD_IDLE_REAPER")
	}
}

func TestStripeSecretGuardRejectsLiveAndArbitrarySecrets(t *testing.T) {
	cases := []string{
		"whsec_live_123456",
		"sk_test_123456",
		"arbitrary_secret",
		"WHSEC_TEST_upper",
	}
	for _, secret := range cases {
		_, err := LoadFromLookup(mapLookup(map[string]string{
			"ACTGUARD_SANDBOX_MODE":          "true",
			"ACTGUARD_STRIPE_WEBHOOK_SECRET": secret,
		}))
		if err == nil {
			t.Fatalf("expected error for invalid stripe secret %q", secret)
		}
	}
}

func TestSandboxModeAllowsEmptyStripeSecret(t *testing.T) {
	cfg, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_SANDBOX_MODE": "true",
		"PORT":                  "9090",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.SandboxMode {
		t.Fatal("expected SandboxMode true")
	}
	if cfg.ListenAddr != ":9090" {
		t.Fatalf("expected :9090, got %s", cfg.ListenAddr)
	}
}

func TestConsolidatedGatewayEnvDefaults(t *testing.T) {
	cfg, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_SANDBOX_MODE":     "true",
		"ACTGUARD_VERILEDGER_BIN":   "/usr/local/bin/veriledger",
		"VERILEDGER_DATABASE_URL":   "postgres://vl:pw@neon.example/veriledger",
		"ACTGUARD_CHAOS_WORKER_CMD": "python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8082 --workers 1",
		"ACTGUARD_CHAOS_IDLE_TTL":   "3m",
		"ORIGIN_SECRET":             "shared-render-secret",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.VeriLedgerHTTPURL != DefaultVeriLedgerHTTPURL {
		t.Fatalf("expected default VeriLedgerHTTPURL %q, got %q", DefaultVeriLedgerHTTPURL, cfg.VeriLedgerHTTPURL)
	}
	if cfg.VeriLedgerDatabaseURL != "postgres://vl:pw@neon.example/veriledger" {
		t.Fatalf("expected VeriLedgerDatabaseURL, got %q", cfg.VeriLedgerDatabaseURL)
	}
	if cfg.ChaosEngineURL != "http://127.0.0.1:8082" {
		t.Fatalf("expected default ChaosEngineURL http://127.0.0.1:8082, got %q", cfg.ChaosEngineURL)
	}
	if cfg.ChaosIdleTTL.String() != "3m0s" {
		t.Fatalf("expected ChaosIdleTTL 3m0s, got %s", cfg.ChaosIdleTTL)
	}
	if cfg.OriginSecret != "shared-render-secret" {
		t.Fatalf("expected ORIGIN_SECRET fallback, got %q", cfg.OriginSecret)
	}

	// Explicit VERILEDGER_HTTP_URL without scheme gets normalized.
	cfg2, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_SANDBOX_MODE": "true",
		"VERILEDGER_HTTP_URL":   "127.0.0.1:8081/",
		"CHAOS_ENGINE_URL":      "127.0.0.1:8082/",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg2.VeriLedgerHTTPURL != "http://127.0.0.1:8081" || cfg2.ChaosEngineURL != "http://127.0.0.1:8082" {
		t.Fatalf("unexpected normalized URLs: vl=%q chaos=%q", cfg2.VeriLedgerHTTPURL, cfg2.ChaosEngineURL)
	}

	// Invalid ACTGUARD_CHAOS_IDLE_TTL rejected.
	if _, err := LoadFromLookup(mapLookup(map[string]string{
		"ACTGUARD_SANDBOX_MODE":   "true",
		"ACTGUARD_CHAOS_IDLE_TTL": "-5s",
	})); err == nil {
		t.Fatal("expected error for negative ACTGUARD_CHAOS_IDLE_TTL")
	}
}
