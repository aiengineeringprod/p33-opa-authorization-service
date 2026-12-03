-- Decision log schema. The API also creates this table idempotently at startup (metadata.create_all),
-- so this file is for operators who prefer migrations run by the database container.
CREATE TABLE IF NOT EXISTS authz_decisions (
  id VARCHAR(36) PRIMARY KEY,
  request_id VARCHAR(64) NOT NULL,
  tenant_id VARCHAR(64) NOT NULL,
  caller_id VARCHAR(64) NOT NULL,
  action VARCHAR(32) NOT NULL,
  resource_type VARCHAR(16) NOT NULL,
  resource_id VARCHAR(64) NOT NULL,
  resource_tenant_id VARCHAR(64) NOT NULL,
  effect VARCHAR(8) NOT NULL,
  matched_rule VARCHAR(96) NOT NULL,
  deny_reasons JSONB NOT NULL,
  policy_version VARCHAR(32) NOT NULL,
  input_sha256 VARCHAR(64) NOT NULL,
  input_keys JSONB NOT NULL,
  purpose_sha256 VARCHAR(64) NOT NULL,
  purpose_length INTEGER NOT NULL,
  cache_hit BOOLEAN NOT NULL,
  latency_ms DOUBLE PRECISION NOT NULL,
  idempotency_key VARCHAR(128),
  request_digest VARCHAR(64),
  response JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_authz_decisions_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS ix_authz_decisions_tenant_id ON authz_decisions (tenant_id);
