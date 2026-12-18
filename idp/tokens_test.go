package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// forge mints a token with arbitrary claims using the harness's real signing key.
func (hs *harness) forge(c Claims, ttl time.Duration) string {
	hs.t.Helper()
	m, err := hs.srv.tokens.mint(c, hs.clock, hs.clock.Add(ttl))
	if err != nil {
		hs.t.Fatal(err)
	}
	return m.token
}

func tamper(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	c := claimsOf(t, token)
	c["scope"] = c["scope"].(string) + " admin"
	b, _ := json.Marshal(c)
	parts[1] = base64.RawURLEncoding.EncodeToString(b)
	return strings.Join(parts, ".")
}

// foreignToken is a well-formed research-agent client token signed by a key the IdP never issued.
func foreignToken(t *testing.T, hs *harness, sameKid bool) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := "attacker-key"
	if sameKid {
		kid = hs.srv.tokens.public.KeyID
	}
	ts, err := newTokenService(testIssuer, jose.JSONWebKey{Key: priv, KeyID: kid, Algorithm: "ES384", Use: "sig"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := ts.mint(Claims{Subject: "agent:research-assistant", Audience: jwt.Audience{testIssuer}, TokenUse: "client"}, hs.clock, hs.clock.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return m.token
}

func TestTokenHeader(t *testing.T) {
	hs := newHarness(t)
	h := decodeSegment(t, hs.userToken(), 0)
	want := map[string]any{"alg": "ES384", "typ": "JWT", "kid": hs.srv.tokens.public.KeyID}
	assertClaims(t, h, want)
}

func TestVerify(t *testing.T) {
	hs := newHarness(t)
	valid := hs.userToken()

	hmacSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("public-key-as-hmac-secret-000000")},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", hs.srv.tokens.public.KeyID))
	if err != nil {
		t.Fatal(err)
	}
	hs256, err := jwt.Signed(hmacSigner).Claims(Claims{Issuer: testIssuer, Subject: "user:alice"}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	otherIssuer, err := newTokenService("http://evil.example", jose.JSONWebKey{
		Key: hs.key.Key, KeyID: hs.key.KeyID, Algorithm: "ES384",
	})
	if err != nil {
		t.Fatal(err)
	}
	foreignIss, err := otherIssuer.mint(Claims{Subject: "user:alice"}, hs.clock, hs.clock.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	notYet, err := hs.srv.tokens.mint(Claims{Subject: "user:alice"}, hs.clock.Add(time.Minute), hs.clock.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		token string
		at    time.Time
		want  error
	}{
		{"valid", valid, hs.clock, nil},
		{"valid until the last second", valid, hs.clock.Add(899 * time.Second), nil},
		{"expired at exp", valid, hs.clock.Add(900 * time.Second), errExpired},
		{"tampered payload", tamper(t, valid), hs.clock, errBadSignature},
		{"foreign key with our kid", foreignToken(t, hs, true), hs.clock, errBadSignature},
		{"foreign key with its own kid", foreignToken(t, hs, false), hs.clock, errNoMatchingKey},
		{"HS256 algorithm confusion", hs256, hs.clock, errAlgNotAllowed},
		{"wrong issuer", foreignIss.token, hs.clock, errClaimsValidation},
		{"not yet valid", notYet.token, hs.clock, errClaimsValidation},
		{"garbage", "not.a.jwt", hs.clock, errMalformed},
		{"empty", "", hs.clock, errMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := hs.srv.tokens.verify(tt.token, tt.at)
			if err != tt.want {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if err == nil && c.Subject != "user:alice" {
				t.Fatalf("sub = %q", c.Subject)
			}
		})
	}
}

func TestExpiredSubjectRejectedAtEndpoint(t *testing.T) {
	hs := newHarness(t)
	user := hs.userToken()
	hs.clock = hs.clock.Add(901 * time.Second)
	research := hs.clientToken("agent:research-assistant", "research-secret")
	assertOAuthError(t, hs.post(exchangeForm(user, research, "mcp-server", "")), "invalid_grant", "subject_token rejected: ERR_JWT_EXPIRED")
}

func TestDiscovery(t *testing.T) {
	hs := newHarness(t)
	body := getJSON(t, hs, "/.well-known/openid-configuration")
	assertClaims(t, body, map[string]any{
		"issuer":                                testIssuer,
		"token_endpoint":                        testIssuer + "/token",
		"jwks_uri":                              testIssuer + "/.well-known/jwks.json",
		"grant_types_supported":                 []string{"password", "client_credentials", grantTokenExchange},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
		"id_token_signing_alg_values_supported": []string{"ES384"},
	})
}

func TestJWKSHasNoPrivateMaterial(t *testing.T) {
	hs := newHarness(t)
	body := getJSON(t, hs, "/.well-known/jwks.json")
	keys, _ := body["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("keys = %v", body["keys"])
	}
	k := keys[0].(map[string]any)
	if _, ok := k["d"]; ok {
		t.Fatal("JWKS leaks the private exponent")
	}
	assertClaims(t, k, map[string]any{"kty": "EC", "crv": "P-384", "alg": "ES384", "use": "sig", "kid": hs.srv.tokens.public.KeyID})
	if k["x"] == nil || k["y"] == nil {
		t.Fatalf("public coordinates missing: %v", k)
	}

	var set jose.JSONWebKeySet
	b, _ := json.Marshal(body)
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseSigned(hs.userToken(), []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		t.Fatal(err)
	}
	var c Claims
	if err := parsed.Claims(set.Keys[0], &c); err != nil {
		t.Fatalf("token does not verify against the published JWKS: %v", err)
	}
}

func TestHealthz(t *testing.T) {
	hs := newHarness(t)
	if body := getJSON(t, hs, "/healthz"); body["ok"] != true {
		t.Fatalf("healthz = %v", body)
	}
}

func getJSON(t *testing.T, hs *harness, path string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	hs.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d", path, rec.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}
