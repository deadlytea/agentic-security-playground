#!/bin/sh
set -eu

echo "[vault-init] waiting for vault at $VAULT_ADDR"
until vault status >/dev/null 2>&1; do sleep 1; done

vault audit enable file file_path=stdout >/dev/null 2>&1 && echo "[vault-init] audit device -> stdout" \
  || echo "[vault-init] audit device already enabled"

vault auth enable jwt >/dev/null 2>&1 || true
vault write auth/jwt/config \
  jwks_url="http://idp:8080/.well-known/jwks.json" \
  bound_issuer="http://idp:8080"

vault policy write inventory-read /init/inventory-read.hcl

vault secrets enable database >/dev/null 2>&1 || true
vault write database/config/appdb \
  plugin_name=postgresql-database-plugin \
  connection_url="postgresql://{{username}}:{{password}}@postgres:5432/appdb?sslmode=disable" \
  username="vault_admin" \
  password="$VAULT_DB_ADMIN_PASSWORD" \
  allowed_roles="inventory-readonly"

vault write database/roles/inventory-readonly \
  db_name=appdb \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT SELECT ON inventory TO \"{{name}}\";" \
  revocation_statements="REVOKE ALL ON inventory FROM \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl=60s \
  max_ttl=60s

vault write auth/jwt/role/mcp-inventory @/init/jwt-role.json

echo "[vault-init] configured: jwt auth (act-chain bound), database engine (60s leases)"
