package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	grantPassword          = "password"
	grantClientCredentials = "client_credentials"
	grantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"

	tokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token"
	tokenTypeJWT    = "urn:ietf:params:oauth:token-type:jwt"
)

var grantTypesSupported = []string{grantPassword, grantClientCredentials, grantTokenExchange}

type oauthError struct {
	status      int
	code        string
	description string
}

func (e *oauthError) Error() string { return e.description }

func oauthErr(status int, code, format string, args ...any) *oauthError {
	return &oauthError{status: status, code: code, description: fmt.Sprintf(format, args...)}
}

// auditCtx accumulates request context as a grant progresses, so a denial records how far it got.
type auditCtx []any

func (c *auditCtx) set(key, value string) {
	if value != "" {
		*c = append(*c, key, value)
	}
}

type grant struct {
	claims Claims
	exp    time.Time
}

func (s *server) runGrant(form url.Values, ctx *auditCtx, now time.Time) (grant, error) {
	switch gt := form.Get("grant_type"); gt {
	case grantPassword:
		return s.passwordGrant(form, ctx, now)
	case grantClientCredentials:
		return s.clientCredentials(form, ctx, now)
	case grantTokenExchange:
		return s.tokenExchange(form, ctx, now)
	default:
		return grant{}, oauthErr(http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type: %s", gt)
	}
}

// passwordGrant stands in for an authorization-code + PKCE login: the resulting token records
// which agent the user consents to delegate to (may_act).
func (s *server) passwordGrant(form url.Values, ctx *auditCtx, now time.Time) (grant, error) {
	username := form.Get("username")
	ctx.set("username", username)
	u, ok := s.dir.users[username]
	if !ok || !secretMatches(u.password, form.Get("password")) {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant", "bad username or password")
	}
	requested := u.scopes
	if scope := form.Get("scope"); scope != "" {
		requested = scopesOf(scope)
	}
	if notEntitled := excluding(requested, u.scopes); len(notEntitled) > 0 {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_scope", "user not entitled to: %s", strings.Join(notEntitled, " "))
	}
	return grant{
		claims: Claims{
			Subject:  u.sub,
			Audience: jwt.Audience{s.issuer},
			Scope:    strings.Join(requested, " "),
			TokenUse: "user",
			MayAct:   &Actor{Sub: u.mayAct},
		},
		exp: now.Add(900 * time.Second),
	}, nil
}

func (s *server) clientCredentials(form url.Values, ctx *auditCtx, now time.Time) (grant, error) {
	clientID := form.Get("client_id")
	ctx.set("client_id", clientID)
	c, err := s.authenticateClient(clientID, form.Get("client_secret"))
	if err != nil {
		return grant{}, err
	}
	aud := s.issuer
	if form.Has("audience") {
		aud = form.Get("audience")
	}
	if aud != s.issuer && !slices.Contains(c.directAudiences, aud) {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_target", "%s may not request audience '%s'", clientID, aud)
	}
	return grant{
		claims: Claims{
			Subject:  clientID,
			Audience: jwt.Audience{aud},
			ClientID: clientID,
			TokenUse: "client",
		},
		exp: now.Add(300 * time.Second),
	}, nil
}

// tokenExchange implements RFC 8693 delegation, producing a composite subject + actor token.
func (s *server) tokenExchange(form url.Values, ctx *auditCtx, now time.Time) (grant, error) {
	audience, scope := form.Get("audience"), form.Get("scope")
	ctx.set("requested_audience", audience)
	ctx.set("requested_scope", scope)

	subjectToken, actorToken := form.Get("subject_token"), form.Get("actor_token")
	if subjectToken == "" || actorToken == "" {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_request",
			"subject_token and actor_token are both required: this IdP issues delegation tokens, never impersonation tokens")
	}
	if !acceptedTokenType(form.Get("subject_token_type")) || !acceptedTokenType(form.Get("actor_token_type")) {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_request", "unsupported subject_token_type or actor_token_type")
	}

	subject, err := s.tokens.verify(subjectToken, now)
	if err != nil {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant", "subject_token rejected: %v", err)
	}
	actor, err := s.tokens.verify(actorToken, now)
	if err != nil {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant", "actor_token rejected: %v", err)
	}
	ctx.set("subject", subject.Subject)
	ctx.set("actor", actor.Subject)

	if actor.TokenUse != "client" {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant", "actor_token must be a client credential issued to the acting workload")
	}
	policy, ok := s.dir.delegation[actor.Subject]
	if !ok {
		return grant{}, oauthErr(http.StatusBadRequest, "unauthorized_client", "%s is not permitted to act on behalf of anyone", actor.Subject)
	}
	if !slices.Contains(policy.audiences, audience) {
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_target", "%s may not obtain tokens for audience '%s'", actor.Subject, audience)
	}

	switch policy.hop {
	case hopUser:
		if subject.TokenUse != "user" {
			return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant", "%s may only exchange end-user tokens", actor.Subject)
		}
		if subject.MayAct == nil || subject.MayAct.Sub != actor.Subject {
			return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant",
				"%s has not authorized %s to act on their behalf (may_act)", subject.Subject, actor.Subject)
		}
	case hopDelegated:
		if subject.Act == nil {
			return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant",
				"%s may only re-delegate tokens that already carry an act claim", actor.Subject)
		}
		if !subject.Audience.Contains(policy.acceptsTokensFor) {
			return grant{}, oauthErr(http.StatusBadRequest, "invalid_grant",
				"subject_token was not issued to %s (aud=%s)", actor.Subject, strings.Join(subject.Audience, ","))
		}
	}

	delegable := intersect(scopesOf(subject.Scope), policy.scopes)
	requested := delegable
	if scope != "" {
		requested = scopesOf(scope)
	}
	switch notDelegable := excluding(requested, delegable); {
	case len(notDelegable) > 0:
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_scope", "scope not delegable: %s", strings.Join(notDelegable, " "))
	case len(requested) == 0:
		return grant{}, oauthErr(http.StatusBadRequest, "invalid_scope", "no delegable scopes")
	}

	exp := now.Add(time.Duration(policy.ttlSeconds) * time.Second)
	if subject.Expiry != nil && subject.Expiry.Time().Before(exp) {
		exp = subject.Expiry.Time()
	}
	return grant{
		claims: Claims{
			Subject:    subject.Subject,
			Audience:   jwt.Audience{audience},
			Scope:      strings.Join(requested, " "),
			Act:        &Actor{Sub: actor.Subject, Act: subject.Act},
			TokenUse:   "delegated",
			ClientID:   actor.Subject,
			SubjectJTI: subject.ID,
		},
		exp: exp,
	}, nil
}

func (s *server) authenticateClient(id, secret string) (client, error) {
	c, ok := s.dir.clients[id]
	if !ok || !secretMatches(c.secret, secret) {
		return client{}, oauthErr(http.StatusUnauthorized, "invalid_client", "client authentication failed")
	}
	return c, nil
}

// secretMatches hashes both sides first so the comparison takes the same time whatever their lengths.
func secretMatches(expected, given string) bool {
	if expected == "" {
		return false
	}
	e, g := sha256.Sum256([]byte(expected)), sha256.Sum256([]byte(given))
	return subtle.ConstantTimeCompare(e[:], g[:]) == 1
}

func acceptedTokenType(t string) bool {
	return t == tokenTypeAccess || t == tokenTypeJWT
}

// scopesOf splits on spaces only, the RFC 6749 scope delimiter.
func scopesOf(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' })
}

func excluding(items, allowed []string) []string {
	return slices.DeleteFunc(slices.Clone(items), func(s string) bool { return slices.Contains(allowed, s) })
}

func intersect(items, allowed []string) []string {
	return slices.DeleteFunc(slices.Clone(items), func(s string) bool { return !slices.Contains(allowed, s) })
}
