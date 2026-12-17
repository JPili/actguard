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
	if cfg.ListenAddr != ":8080" {
		t.Fatalf("expected :8080, got %s", cfg.ListenAddr)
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
