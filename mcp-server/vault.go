package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// vaultClient trades a vault-audience delegated JWT for short-lived database credentials.
type vaultClient struct {
	addr      string
	role      string
	credsPath string
	http      *http.Client
}

type dbCredential struct {
	username string
	password string
	leaseID  string
	leaseTTL int
}

func (v *vaultClient) dbCredential(ctx context.Context, jwt string) (dbCredential, error) {
	var login struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
		Errors []string `json:"errors"`
	}
	status, err := v.do(ctx, http.MethodPost, "/v1/auth/jwt/login", "", map[string]string{"role": v.role, "jwt": jwt}, &login)
	if err != nil {
		return dbCredential{}, err
	}
	if status != http.StatusOK {
		return dbCredential{}, denied("Vault login denied: %s", vaultErrors(login.Errors, status))
	}
	if login.Auth.ClientToken == "" {
		return dbCredential{}, failed("vault error", errors.New("login response has no client_token"))
	}

	var lease struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int    `json:"lease_duration"`
		Data          struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
		Errors []string `json:"errors"`
	}
	status, err = v.do(ctx, http.MethodGet, "/v1/"+v.credsPath, login.Auth.ClientToken, nil, &lease)
	if err != nil {
		return dbCredential{}, err
	}
	if status != http.StatusOK {
		return dbCredential{}, denied("Vault refused DB credentials: %s", vaultErrors(lease.Errors, status))
	}
	if lease.Data.Username == "" || lease.Data.Password == "" {
		return dbCredential{}, failed("vault error", errors.New("lease has no username or password"))
	}
	return dbCredential{
		username: lease.Data.Username,
		password: lease.Data.Password,
		leaseID:  lease.LeaseID,
		leaseTTL: lease.LeaseDuration,
	}, nil
}

// do sends one Vault API request. A body that fails to decode is an error only on success,
// since error responses from proxies in front of Vault may not be JSON.
func (v *vaultClient) do(ctx context.Context, method, path, token string, in, out any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()

	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, failed("vault error", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.addr+path, body)
	if err != nil {
		return 0, failed("vault error", err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}

	resp, err := v.http.Do(req)
	if err != nil {
		return 0, failed("vault unavailable", err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, upstreamMaxBytes)).Decode(out); err != nil && resp.StatusCode == http.StatusOK {
		return 0, failed("vault error", err)
	}
	return resp.StatusCode, nil
}

func vaultErrors(errs []string, status int) string {
	if len(errs) == 0 {
		return fmt.Sprintf("HTTP %d", status)
	}
	return strings.Join(errs, "; ")
}
