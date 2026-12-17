package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleApprover Role = "approver"
)

const (
	DefaultJWKSCooldown = 30 * time.Second
	maxJWKSBytes        = 1 << 20 // 1 MiB
)

// Actor represents the authenticated principal and role for a request.
type Actor struct {
	ID   string
	Role Role
}

type actorCtxKey struct{}

// WithActor attaches an authenticated Actor to ctx.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, a)
}

// ActorFromContext extracts the authenticated Actor from ctx.
func ActorFromContext(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorCtxKey{}).(Actor)
	return a, ok
}

// ParseRole validates a sandbox/JWT role string.
func ParseRole(raw string) (Role, bool) {
	switch Role(strings.ToLower(strings.TrimSpace(raw))) {
	case RoleViewer:
		return RoleViewer, true
	case RoleOperator:
		return RoleOperator, true
	case RoleApprover:
		return RoleApprover, true
	default:
		return "", false
	}
}

// HasRole checks whether actor has one of the allowed roles.
func (a Actor) HasRole(allowed ...Role) bool {
	for _, r := range allowed {
		if a.Role == r {
			return true
		}
	}
	return false
}

// OriginGuard enforces constant-time X-Origin-Secret matching before any DB or OTel work.
func OriginGuard(secret string, next http.Handler) http.Handler {
	if secret == "" {
		return next
	}
	expected := []byte(secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("X-Origin-Secret"))
		if len(got) != len(expected) || subtle.ConstantTimeCompare(got, expected) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// VerifierConfig configures authentication in fail-closed OIDC/JWKS or sandbox mode.
type VerifierConfig struct {
	SandboxMode  bool
	JWKSURL      string
	Issuer       string
	Audience     string
	Cooldown     time.Duration
	HTTPClient   *http.Client
	NowFunc      func() time.Time
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Verifier authenticates HTTP requests via OAuth2/JWKS JWT or sandbox headers.
type Verifier struct {
	cfg        VerifierConfig
	httpClient *http.Client
	now        func() time.Time

	mu          sync.RWMutex
	keys        map[string]any // kid -> *rsa.PublicKey or *ecdsa.PublicKey
	lastRefresh time.Time
	refreshMu   sync.Mutex
}

// NewVerifier creates a request authenticator.
func NewVerifier(cfg VerifierConfig) *Verifier {
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = DefaultJWKSCooldown
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Verifier{
		cfg:        cfg,
		httpClient: client,
		now:        nowFn,
		keys:       make(map[string]any),
	}
}

// SandboxMode reports whether sandbox header auth is enabled (false = fail-closed JWT mode).
func (v *Verifier) SandboxMode() bool {
	return v != nil && v.cfg.SandboxMode
}

// Authenticate validates the incoming request and returns an Actor or an HTTP status + error.
func (v *Verifier) Authenticate(r *http.Request) (Actor, int, error) {
	if v.cfg.SandboxMode {
		roleHeader := strings.TrimSpace(r.Header.Get("X-Sandbox-Role"))
		role := RoleViewer
		if roleHeader != "" {
			parsed, ok := ParseRole(roleHeader)
			if !ok {
				return Actor{}, http.StatusBadRequest, fmt.Errorf("invalid X-Sandbox-Role %q", roleHeader)
			}
			role = parsed
		}
		actorID := strings.TrimSpace(r.Header.Get("X-Actor-Id"))
		if actorID == "" {
			actorID = "sandbox-" + string(role)
		}
		return Actor{ID: actorID, Role: role}, http.StatusOK, nil
	}

	// Fail-closed mode: ignore X-Sandbox-Role and X-Actor-Id completely.
	authz := r.Header.Get("Authorization")
	if authz == "" {
		return Actor{}, http.StatusUnauthorized, errors.New("missing Authorization header")
	}
	const bearerPrefix = "Bearer "
	if len(authz) <= len(bearerPrefix) || !strings.EqualFold(authz[:len(bearerPrefix)], bearerPrefix) {
		return Actor{}, http.StatusUnauthorized, errors.New("invalid Authorization scheme")
	}
	token := strings.TrimSpace(authz[len(bearerPrefix):])
	actor, err := v.VerifyJWT(r.Context(), token)
	if err != nil {
		return Actor{}, http.StatusUnauthorized, err
	}
	return actor, http.StatusOK, nil
}

// Middleware authenticates requests and attaches the Actor to context.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, status, err := v.Authenticate(r)
		if err != nil {
			writeAuthError(w, status, err.Error())
			return
		}
		next.ServeHTTP(w, r.WithContext(WithActor(r.Context(), actor)))
	})
}

// RequireRoles wraps a handler to enforce RBAC roles.
func RequireRoles(allowed ...Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := ActorFromContext(r.Context())
			if !ok || !actor.HasRole(allowed...) {
				writeAuthError(w, http.StatusForbidden, "forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Exp   *int64          `json:"exp"`
	Nbf   *int64          `json:"nbf"`
	Role  string          `json:"role"`
	Roles []string        `json:"roles"`
}

// VerifyJWT verifies an RS256 or ES256 compact JWT against cached/refreshed JWKS keys.
func (v *Verifier) VerifyJWT(ctx context.Context, token string) (Actor, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Actor{}, errors.New("malformed jwt")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Actor{}, errors.New("invalid jwt header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return Actor{}, errors.New("invalid jwt header json")
	}

	// Pin allowed asymmetric algorithms; explicitly reject alg=none and HS*.
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return Actor{}, fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}
	if hdr.Kid == "" {
		return Actor{}, errors.New("missing jwt kid")
	}

	pubKey, ok := v.lookupKey(hdr.Kid)
	if !ok {
		if err := v.refreshJWKS(ctx); err != nil {
			return Actor{}, fmt.Errorf("jwks refresh failed: %w", err)
		}
		pubKey, ok = v.lookupKey(hdr.Kid)
		if !ok {
			return Actor{}, fmt.Errorf("unknown jwt kid %q", hdr.Kid)
		}
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Actor{}, errors.New("invalid jwt signature encoding")
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))

	switch hdr.Alg {
	case "RS256":
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return Actor{}, errors.New("key type mismatch for RS256")
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sigBytes); err != nil {
			return Actor{}, errors.New("invalid RS256 signature")
		}
	case "ES256":
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return Actor{}, errors.New("key type mismatch for ES256")
		}
		if len(sigBytes) != 64 {
			return Actor{}, errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return Actor{}, errors.New("invalid ES256 signature")
		}
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Actor{}, errors.New("invalid jwt claims encoding")
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return Actor{}, errors.New("invalid jwt claims json")
	}

	if claims.Iss != v.cfg.Issuer {
		return Actor{}, errors.New("invalid jwt issuer")
	}
	if !audienceContains(claims.Aud, v.cfg.Audience) {
		return Actor{}, errors.New("invalid jwt audience")
	}
	nowUnix := v.now().UTC().Unix()
	if claims.Exp == nil || nowUnix >= *claims.Exp {
		return Actor{}, errors.New("jwt expired")
	}
	if claims.Nbf != nil && nowUnix < *claims.Nbf {
		return Actor{}, errors.New("jwt not yet valid")
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return Actor{}, errors.New("missing jwt sub")
	}

	role := RoleViewer
	if claims.Role != "" {
		parsed, ok := ParseRole(claims.Role)
		if !ok {
			return Actor{}, fmt.Errorf("invalid jwt role %q", claims.Role)
		}
		role = parsed
	} else if len(claims.Roles) > 0 {
		for _, candidate := range claims.Roles {
			if parsed, ok := ParseRole(candidate); ok {
				role = parsed
				break
			}
		}
	}

	return Actor{ID: claims.Sub, Role: role}, nil
}

func audienceContains(raw json.RawMessage, target string) bool {
	if len(raw) == 0 || target == "" {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == target
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		for _, a := range multi {
			if a == target {
				return true
			}
		}
	}
	return false
}

func (v *Verifier) lookupKey(kid string) (any, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok := v.keys[kid]
	return k, ok
}

func (v *Verifier) refreshJWKS(ctx context.Context) error {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now := v.now()
	v.mu.RLock()
	last := v.lastRefresh
	v.mu.RUnlock()
	if !last.IsZero() && now.Sub(last) < v.cfg.Cooldown {
		return errors.New("jwks refresh rate-limited")
	}

	if v.cfg.JWKSURL == "" {
		return errors.New("empty jwks url")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return err
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}

	parsed := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" {
			continue
		}
		pub, err := parseJWK(k)
		if err == nil {
			parsed[k.Kid] = pub
		}
	}

	v.mu.Lock()
	v.keys = parsed
	v.lastRefresh = now
	v.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (any, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nBytes)
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if n.Sign() <= 0 || e <= 0 {
			return nil, errors.New("invalid rsa jwk")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported ec curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		if len(xBytes) == 0 || len(xBytes) > 32 || len(yBytes) == 0 || len(yBytes) > 32 {
			return nil, errors.New("invalid ec jwk coordinate length")
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1+32-len(xBytes):33], xBytes)
		copy(uncompressed[33+32-len(yBytes):65], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
		if err != nil {
			return nil, errors.New("ec point not on P-256 curve")
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("unsupported jwk kty %q", k.Kty)
	}
}
