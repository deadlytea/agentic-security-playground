package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	audience    = "mcp-server"
	clockLeeway = 5 * time.Second
)

var requiredClaims = []string{"exp", "iat", "iss", "aud", "sub", "jti"}

// authError is an RFC 6750 bearer-token failure.
type authError struct {
	status      int
	code        string
	description string
}

func (e *authError) Error() string { return e.description }

// caller is the verified identity behind one /mcp request.
type caller struct {
	token      string
	subject    string
	jti        string
	scope      string
	actorChain []any
	traceID    string
}

func (c caller) hasScope(s string) bool { return slices.Contains(strings.Fields(c.scope), s) }

type authenticator struct {
	keys   *keySet
	issuer string
	actors []string
}

func newAuthenticator(keys *keySet, issuer string, actors []string) *authenticator {
	return &authenticator{keys: keys, issuer: issuer, actors: actors}
}

// authenticate verifies the bearer token in an Authorization header value. Errors are *authError.
func (a *authenticator) authenticate(ctx context.Context, header string) (caller, error) {
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return caller{}, &authError{http.StatusUnauthorized, "invalid_request", "missing bearer token"}
	}
	token := strings.TrimSpace(header[len(prefix):])

	std, all, err := a.verify(ctx, token)
	if err != nil {
		return caller{}, &authError{http.StatusUnauthorized, "invalid_token", "token rejected: " + err.Error()}
	}

	act, _ := all["act"].(map[string]any)
	actor, _ := act["sub"].(string)
	if actor == "" {
		return caller{}, &authError{http.StatusUnauthorized, "invalid_token",
			"delegation required: token has no 'act' claim, so no agent is accountable for this call"}
	}
	if !slices.Contains(a.actors, actor) {
		return caller{}, &authError{http.StatusForbidden, "insufficient_scope",
			fmt.Sprintf("actor '%s' is not allowlisted for this server", actor)}
	}

	scope, _ := all["scope"].(string)
	return caller{
		token:      token,
		subject:    std.Subject,
		jti:        std.ID,
		scope:      scope,
		actorChain: actorChain(act),
	}, nil
}

// verify checks the ES384 signature against the IdP's JWKS and validates the registered claims.
func (a *authenticator) verify(ctx context.Context, token string) (jwt.Claims, map[string]any, error) {
	var std jwt.Claims
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		if _, ok := errors.AsType[*jose.ErrUnexpectedSignatureAlgorithm](err); ok {
			return std, nil, errors.New("signing algorithm not allowed")
		}
		return std, nil, errors.New("malformed token")
	}

	key, err := a.keys.get(ctx, tok.Headers[0].KeyID)
	if err != nil {
		return std, nil, err
	}

	var all map[string]any
	if err := tok.Claims(key, &std, &all); err != nil {
		if errors.Is(err, jose.ErrCryptoFailure) {
			return std, nil, errors.New("signature verification failed")
		}
		return std, nil, errors.New("invalid claims")
	}
	for _, name := range requiredClaims {
		if all[name] == nil {
			return std, nil, fmt.Errorf("token is missing the %q claim", name)
		}
	}
	if std.Expiry == nil || std.IssuedAt == nil || std.Subject == "" || std.ID == "" {
		return std, nil, errors.New("token has empty registered claims")
	}

	expected := jwt.Expected{Issuer: a.issuer, AnyAudience: jwt.Audience{audience}}
	if err := std.ValidateWithLeeway(expected, clockLeeway); err != nil {
		return std, nil, claimsError(err)
	}
	return std, all, nil
}

func claimsError(err error) error {
	switch {
	case errors.Is(err, jwt.ErrExpired):
		return errors.New("token has expired")
	case errors.Is(err, jwt.ErrNotValidYet):
		return errors.New("token is not yet valid (nbf)")
	case errors.Is(err, jwt.ErrIssuedInTheFuture):
		return errors.New("token is not yet valid (iat)")
	case errors.Is(err, jwt.ErrInvalidAudience):
		return errors.New("invalid audience")
	case errors.Is(err, jwt.ErrInvalidIssuer):
		return errors.New("invalid issuer")
	}
	return errors.New("invalid claims")
}

// actorChain flattens nested act claims, outermost (most recent) actor first.
func actorChain(act map[string]any) []any {
	var chain []any
	for act != nil {
		chain = append(chain, act["sub"])
		act, _ = act["act"].(map[string]any)
	}
	return chain
}
