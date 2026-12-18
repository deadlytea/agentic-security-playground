package main

import (
	"errors"
	"log"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/deadlytea/agentic-security-playground/internal/web"
)

const maxFormBytes = 64 << 10

type server struct {
	issuer string
	dir    directory
	tokens *tokenService
	audit  *slog.Logger
	now    func() time.Time
}

func newServer(issuer string, dir directory, tokens *tokenService, audit *slog.Logger) *server {
	return &server{issuer: issuer, dir: dir, tokens: tokens, audit: audit, now: time.Now}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", web.Healthz)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("POST /token", s.handleToken)
	return mux
}

func (s *server) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	web.WriteJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.issuer,
		"token_endpoint":                        s.issuer + "/token",
		"jwks_uri":                              s.issuer + "/.well-known/jwks.json",
		"grant_types_supported":                 grantTypesSupported,
		"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
		"id_token_signing_alg_values_supported": []string{string(signingAlg)},
	})
}

func (s *server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	web.WriteJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{s.tokens.public}})
}

type tokenResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
}

func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	parseErr := r.ParseForm()
	form := r.PostForm

	ctx := auditCtx{}
	ctx.set("grant", form.Get("grant_type"))
	ctx.set("trace_id", r.Header.Get("X-Trace-Id"))

	if parseErr != nil {
		s.deny(w, ctx, oauthErr(http.StatusBadRequest, "invalid_request", "malformed form body"))
		return
	}
	now := s.now()
	g, err := s.runGrant(form, &ctx, now)
	if err != nil {
		s.deny(w, ctx, err)
		return
	}
	m, err := s.tokens.mint(g.claims, now, g.exp)
	if err != nil {
		s.deny(w, ctx, err)
		return
	}

	s.audit.Info("token.issued", append(ctx,
		"decision", "allow",
		"sub", g.claims.Subject,
		"aud", g.claims.Audience,
		"scope", g.claims.Scope,
		optional("act", g.claims.Act),
		optional("may_act", g.claims.MayAct),
		"jti", m.jti,
		"expires_in", m.expiresIn,
	)...)

	resp := tokenResponse{AccessToken: m.token, TokenType: "Bearer", ExpiresIn: m.expiresIn, Scope: g.claims.Scope}
	if form.Get("grant_type") == grantTokenExchange {
		resp.IssuedTokenType = tokenTypeAccess
	}
	web.WriteJSON(w, http.StatusOK, resp)
}

func (s *server) deny(w http.ResponseWriter, ctx auditCtx, err error) {
	var oe *oauthError
	if !errors.As(err, &oe) {
		log.Printf("token endpoint: %v", err)
		oe = oauthErr(http.StatusInternalServerError, "server_error", "internal error")
	}
	s.audit.Info("token.denied", append(ctx, "decision", "deny", "error", oe.code, "reason", oe.description)...)
	web.WriteJSON(w, oe.status, map[string]string{"error": oe.code, "error_description": oe.description})
}

// optional yields an empty attr, which slog drops, when a is nil.
func optional(key string, a *Actor) slog.Attr {
	if a == nil {
		return slog.Attr{}
	}
	return slog.Any(key, a)
}
