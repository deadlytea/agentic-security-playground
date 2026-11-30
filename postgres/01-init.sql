\set ON_ERROR_STOP on
\getenv vault_pw VAULT_DB_ADMIN_PASSWORD

CREATE TABLE inventory (
  sku       text PRIMARY KEY,
  name      text NOT NULL,
  qty       integer NOT NULL,
  warehouse text NOT NULL
);
INSERT INTO inventory VALUES
  ('SKU-1001', 'Titanium hinge bracket', 42, 'YYZ-1'),
  ('SKU-1002', 'Carbon drive sprocket', 0, 'YUL-2'),
  ('SKU-1003', 'Fibre optic spool 500m', 128, 'YVR-1');

-- Vault's management identity: may create/drop roles and grant only SELECT on inventory.
CREATE ROLE vault_admin WITH LOGIN CREATEROLE PASSWORD :'vault_pw';
GRANT CONNECT ON DATABASE appdb TO vault_admin;
GRANT SELECT ON inventory TO vault_admin WITH GRANT OPTION;
