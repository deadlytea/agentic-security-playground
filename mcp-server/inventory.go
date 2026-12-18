package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
)

const dbConnectTimeoutSeconds = 5

type stockItem struct {
	sku       string
	name      string
	qty       int
	warehouse string
}

// stockStore looks up one SKU using credentials that are only valid for this call.
type stockStore interface {
	lookup(ctx context.Context, cred dbCredential, sku string) (stockItem, bool, error)
}

// inventory answers query_inventory: re-delegate at the IdP, log in to Vault, then query
// Postgres as a freshly minted 60-second database role.
type inventory struct {
	idp   *idpClient
	vault *vaultClient
	store stockStore
	log   *slog.Logger
}

func (inv *inventory) query(ctx context.Context, c caller, sku string) (string, error) {
	own, err := inv.idp.clientToken(ctx, c.traceID)
	if err != nil {
		return "", err
	}
	vaultJWT, err := inv.idp.exchange(ctx, c.traceID, c.token, own)
	if err != nil {
		return "", err
	}
	cred, err := inv.vault.dbCredential(ctx, vaultJWT)
	if err != nil {
		return "", err
	}
	inv.log.Info("vault.credentials_issued", "decision", "allow", "trace_id", c.traceID,
		"db_user", cred.username, "lease_id", cred.leaseID, "lease_ttl_s", cred.leaseTTL)

	item, found, err := inv.store.lookup(ctx, cred, sku)
	if err != nil {
		return "", failed("database error", err)
	}
	if !found {
		return sku + ": no such SKU", nil
	}
	return fmt.Sprintf("%s '%s': %d units in %s (queried as ephemeral DB user %s, lease TTL %ds)",
		item.sku, item.name, item.qty, item.warehouse, cred.username, cred.leaseTTL), nil
}

type pgStore struct {
	host     string
	database string
}

func (s pgStore) lookup(ctx context.Context, cred dbCredential, sku string) (stockItem, bool, error) {
	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(cred.username, cred.password),
		Host:     s.host,
		Path:     "/" + s.database,
		RawQuery: fmt.Sprintf("connect_timeout=%d", dbConnectTimeoutSeconds),
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn.String())
	if err != nil {
		return stockItem{}, false, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()

	var it stockItem
	err = conn.QueryRow(ctx, "SELECT sku, name, qty, warehouse FROM inventory WHERE sku = $1", sku).
		Scan(&it.sku, &it.name, &it.qty, &it.warehouse)
	if errors.Is(err, pgx.ErrNoRows) {
		return stockItem{}, false, nil
	}
	if err != nil {
		return stockItem{}, false, err
	}
	return it, true, nil
}
