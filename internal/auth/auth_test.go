package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func signRS256(t *testing.T, priv *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign rs256: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("sign es256: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
	}
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 {
		panic("invalid P-256 public key")
	}
	return map[string]any{
		"kty": "EC",
		"kid": kid,
		"alg": "ES256",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

func TestOriginGuardRejectsZeroSideEffects(t *testing.T) {
	var downstreamCalls atomic.Int32
	h := OriginGuard("super-origin-secret", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	// Missing header -> 403 {"error":"forbidden"}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if rec.Body.String() != `{"error":"forbidden"}` {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
	if rec.Body.Len() >= 200 {
		t.Fatalf("body too large: %d", rec.Body.Len())
	}
	if downstreamCalls.Load() != 0 {
		t.Fatalf("downstream handler should not be invoked")
	}

	// Valid header passes through.
	req2 := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req2.Header.Set("X-Origin-Secret", "super-origin-secret")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || downstreamCalls.Load() != 1 {
		t.Fatalf("expected 200 and 1 downstream call, got %d / %d", rec2.Code, downstreamCalls.Load())
	}
}

func TestJWTFailClosedVerificationAndCooldown(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var jwksHits atomic.Int32
	var serveNewKid atomic.Bool
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwksHits.Add(1)
		keys := []map[string]any{rsaJWK("rsa-1", &rsaPriv.PublicKey)}
		if serveNewKid.Load() {
			keys = append(keys, ecJWK("ec-2", &ecPriv.PublicKey))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer jwksSrv.Close()

	now := time.Unix(1734400000, 0).UTC()
	v := NewVerifier(VerifierConfig{
		SandboxMode: false,
		JWKSURL:     jwksSrv.URL,
		Issuer:      "https://issuer.actguard.test",
		Audience:    "actguard-api",
		Cooldown:    30 * time.Second,
		NowFunc:     func() time.Time { return now },
	})

	// 1. Sandbox headers MUST be ignored when SandboxMode=false.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/snapshot", nil)
	reqNoAuth.Header.Set("X-Sandbox-Role", "approver")
	reqNoAuth.Header.Set("X-Actor-Id", "spoofed")
	if _, code, err := v.Authenticate(reqNoAuth); err == nil || code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Authorization missing even with sandbox headers, got code=%d err=%v", code, err)
	}

	// 2. Valid RS256 token succeeds and ignores X-Sandbox-Role override.
	validTok := signRS256(t, rsaPriv,
		map[string]any{"alg": "RS256", "kid": "rsa-1"},
		map[string]any{"iss": "https://issuer.actguard.test", "aud": "actguard-api", "sub": "user-1", "role": "operator", "exp": now.Add(5 * time.Minute).Unix()},
	)
	reqValid := httptest.NewRequest(http.MethodPost, "/api/actions", nil)
	reqValid.Header.Set("Authorization", "Bearer "+validTok)
	reqValid.Header.Set("X-Sandbox-Role", "approver")
	actor, code, err := v.Authenticate(reqValid)
	if err != nil || code != http.StatusOK {
		t.Fatalf("expected valid JWT to succeed, got code=%d err=%v", code, err)
	}
	if actor.ID != "user-1" || actor.Role != RoleOperator {
		t.Fatalf("expected user-1/operator, got %+v", actor)
	}

	// 3. Reject alg=none, HS256, expired, wrong audience.
	hbNone, _ := json.Marshal(map[string]any{"alg": "none", "kid": "rsa-1"})
	cbValid, _ := json.Marshal(map[string]any{"iss": "https://issuer.actguard.test", "aud": "actguard-api", "sub": "u", "exp": now.Add(5 * time.Minute).Unix()})
	algNoneTok := base64.RawURLEncoding.EncodeToString(hbNone) + "." + base64.RawURLEncoding.EncodeToString(cbValid) + "."
	if _, err := v.VerifyJWT(reqValid.Context(), algNoneTok); err == nil {
		t.Fatal("expected alg=none rejection")
	}

	hbHS, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "rsa-1"})
	hsIn := base64.RawURLEncoding.EncodeToString(hbHS) + "." + base64.RawURLEncoding.EncodeToString(cbValid)
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(hsIn))
	hsTok := hsIn + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := v.VerifyJWT(reqValid.Context(), hsTok); err == nil {
		t.Fatal("expected HS256 rejection")
	}

	expTok := signRS256(t, rsaPriv,
		map[string]any{"alg": "RS256", "kid": "rsa-1"},
		map[string]any{"iss": "https://issuer.actguard.test", "aud": "actguard-api", "sub": "user-1", "exp": now.Add(-time.Second).Unix()},
	)
	if _, err := v.VerifyJWT(reqValid.Context(), expTok); err == nil {
		t.Fatal("expected expired JWT rejection")
	}

	wrongAudTok := signRS256(t, rsaPriv,
		map[string]any{"alg": "RS256", "kid": "rsa-1"},
		map[string]any{"iss": "https://issuer.actguard.test", "aud": "other-api", "sub": "user-1", "exp": now.Add(time.Minute).Unix()},
	)
	if _, err := v.VerifyJWT(reqValid.Context(), wrongAudTok); err == nil {
		t.Fatal("expected wrong audience rejection")
	}

	// 4. Unknown kid is rate-limited within 30s cooldown, then refreshes after 31s.
	serveNewKid.Store(true)
	esTok := signES256(t, ecPriv,
		map[string]any{"alg": "ES256", "kid": "ec-2"},
		map[string]any{"iss": "https://issuer.actguard.test", "aud": "actguard-api", "sub": "user-2", "role": "approver", "exp": now.Add(5 * time.Minute).Unix()},
	)
	if _, err := v.VerifyJWT(reqValid.Context(), esTok); err == nil {
		t.Fatal("expected cooldown rate-limit error before 30s")
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected jwksHits=1 during cooldown, got %d", jwksHits.Load())
	}

	now = now.Add(31 * time.Second)
	actor2, err := v.VerifyJWT(reqValid.Context(), esTok)
	if err != nil {
		t.Fatalf("expected ES256 token after JWKS refresh, got %v", err)
	}
	if actor2.ID != "user-2" || actor2.Role != RoleApprover {
		t.Fatalf("unexpected actor2: %+v", actor2)
	}
	if jwksHits.Load() != 2 {
		t.Fatalf("expected jwksHits=2 after refresh, got %d", jwksHits.Load())
	}
}

func TestSandboxModeRoleSwitcher(t *testing.T) {
	v := NewVerifier(VerifierConfig{SandboxMode: true})

	req := httptest.NewRequest(http.MethodGet, "/api/snapshot", nil)
	a, code, err := v.Authenticate(req)
	if err != nil || code != http.StatusOK || a.Role != RoleViewer || a.ID != "sandbox-viewer" {
		t.Fatalf("unexpected default sandbox actor: %+v code=%d err=%v", a, code, err)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/api/snapshot", nil)
	reqBad.Header.Set("X-Sandbox-Role", "superadmin")
	if _, code, err := v.Authenticate(reqBad); err == nil || code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sandbox role, got %d %v", code, err)
	}
}
