package main

import (
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Actor is an RFC 8693 act/may_act claim; Act nests the previous actor in a delegation chain.
type Actor struct {
	Sub string `json:"sub"`
	Act *Actor `json:"act,omitempty"`
}

// Claims is the JWT payload for every token this IdP issues or accepts.
type Claims struct {
	Issuer     string           `json:"iss,omitempty"`
	Subject    string           `json:"sub,omitempty"`
	Audience   jwt.Audience     `json:"aud,omitempty"`
	IssuedAt   *jwt.NumericDate `json:"iat,omitempty"`
	NotBefore  *jwt.NumericDate `json:"nbf,omitempty"`
	Expiry     *jwt.NumericDate `json:"exp,omitempty"`
	ID         string           `json:"jti,omitempty"`
	Scope      string           `json:"scope"`
	TokenUse   string           `json:"token_use,omitempty"`
	ClientID   string           `json:"client_id,omitempty"`
	MayAct     *Actor           `json:"may_act,omitempty"`
	Act        *Actor           `json:"act,omitempty"`
	SubjectJTI string           `json:"subject_jti,omitempty"`
}

// These strings reach clients in error_description; they keep the codes the original
// Node IdP (panva/jose) reported so scripts and docs that match on them still work.
var (
	errMalformed        = errors.New("ERR_JWS_INVALID")
	errAlgNotAllowed    = errors.New("ERR_JOSE_ALG_NOT_ALLOWED")
	errNoMatchingKey    = errors.New("ERR_JWKS_NO_MATCHING_KEY")
	errBadSignature     = errors.New("ERR_JWS_SIGNATURE_VERIFICATION_FAILED")
	errInvalidPayload   = errors.New("ERR_JWT_INVALID")
	errClaimsValidation = errors.New("ERR_JWT_CLAIM_VALIDATION_FAILED")
	errExpired          = errors.New("ERR_JWT_EXPIRED")
)

// parseAlgs is deliberately broad so a token signed with the wrong algorithm is
// reported as such rather than as malformed; only signingAlg is ever accepted.
var parseAlgs = []jose.SignatureAlgorithm{
	jose.EdDSA, jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512,
}

type tokenService struct {
	issuer string
	signer jose.Signer
	public jose.JSONWebKey
}

type minted struct {
	token     string
	jti       string
	expiresIn int64
}

func newTokenService(issuer string, key jose.JSONWebKey) (*tokenService, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: signingAlg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	return &tokenService{issuer: issuer, signer: signer, public: key.Public()}, nil
}

func (t *tokenService) mint(c Claims, now, exp time.Time) (minted, error) {
	c.Issuer = t.issuer
	c.IssuedAt = jwt.NewNumericDate(now)
	c.NotBefore = c.IssuedAt
	c.Expiry = jwt.NewNumericDate(exp)
	c.ID = uuid.NewV4().String()
	token, err := jwt.Signed(t.signer).Claims(c).Serialize()
	if err != nil {
		return minted{}, fmt.Errorf("sign token: %w", err)
	}
	return minted{token: token, jti: c.ID, expiresIn: exp.Unix() - now.Unix()}, nil
}

// verify checks signature, algorithm, issuer, nbf and exp with no clock leeway.
func (t *tokenService) verify(token string, now time.Time) (Claims, error) {
	parsed, err := jwt.ParseSigned(token, parseAlgs)
	if err != nil || len(parsed.Headers) != 1 {
		return Claims{}, errMalformed
	}
	header := parsed.Headers[0]
	if header.Algorithm != string(signingAlg) {
		return Claims{}, errAlgNotAllowed
	}
	if header.KeyID != "" && header.KeyID != t.public.KeyID {
		return Claims{}, errNoMatchingKey
	}

	if err := parsed.Claims(t.public.Key); err != nil {
		return Claims{}, errBadSignature
	}
	var c Claims
	// The signature was verified just above; this only decodes the payload.
	if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
		return Claims{}, errInvalidPayload
	}

	sec := now.Unix()
	switch {
	case c.Issuer != t.issuer:
		return Claims{}, errClaimsValidation
	case c.NotBefore != nil && int64(*c.NotBefore) > sec:
		return Claims{}, errClaimsValidation
	case c.Expiry != nil && int64(*c.Expiry) <= sec:
		return Claims{}, errExpired
	}
	return c, nil
}
