package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	upstreamTimeout    = 10 * time.Second
	upstreamMaxBytes   = 1 << 20
)

// idpClient obtains the server's own token and re-delegates caller tokens at the IdP.
type idpClient struct {
	baseURL      string
	clientID     string
	clientSecret string
	http         *http.Client
}

func (c *idpClient) clientToken(ctx context.Context, traceID string) (string, error) {
	return c.token(ctx, traceID, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.clientID},
		"client_secret": {c.clientSecret},
	})
}

// exchange performs the second-hop RFC 8693 exchange; the result carries
// act={sub: svc:mcp-server, act: {sub: agent:...}} and aud=vault.
func (c *idpClient) exchange(ctx context.Context, traceID, subjectToken, actorToken string) (string, error) {
	return c.token(ctx, traceID, url.Values{
		"grant_type":         {grantTokenExchange},
		"subject_token":      {subjectToken},
		"subject_token_type": {tokenTypeAccess},
		"actor_token":        {actorToken},
		"actor_token_type":   {tokenTypeAccess},
		"audience":           {"vault"},
		"scope":              {"inventory:read"},
	})
}

func (c *idpClient) token(ctx context.Context, traceID string, form url.Values) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", failed("idp error", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Trace-Id", traceID)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", failed("idp unavailable", err)
	}
	defer resp.Body.Close()

	var body struct {
		AccessToken      string `json:"access_token"`
		ErrorDescription string `json:"error_description"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, upstreamMaxBytes)).Decode(&body)
	if resp.StatusCode != http.StatusOK {
		return "", denied("IdP refused token request: %s", orStatus(body.ErrorDescription, resp))
	}
	if decodeErr != nil {
		return "", failed("idp error", decodeErr)
	}
	if body.AccessToken == "" {
		return "", failed("idp error", errors.New("token response has no access_token"))
	}
	return body.AccessToken, nil
}

func orStatus(detail string, resp *http.Response) string {
	if detail != "" {
		return detail
	}
	return "HTTP " + resp.Status
}
