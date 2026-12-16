-- PostgreSQL 16 ACID OLTP Schema for Motor RCS/SMS

CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    rate_limit_tps INTEGER NOT NULL DEFAULT 10000,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_keys (
    key_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS campaigns (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    default_channel TEXT NOT NULL DEFAULT 'RCS',
    fallback_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS templates (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    rcs_payload JSONB NOT NULL,
    sms_fallback_text TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS credit_balances (
    client_id TEXT PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    balance_units BIGINT NOT NULL DEFAULT 0 CHECK (balance_units >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed initial local test data
INSERT INTO clients (id, name, rate_limit_tps, active)
VALUES ('default', 'Default Local Tenant', 100000, TRUE),
       ('acme', 'Acme Telecom Corp', 50000, TRUE)
ON CONFLICT (id) DO NOTHING;

INSERT INTO api_keys (key_hash, client_id, label, active)
VALUES ('dev-key-default', 'default', 'Local Dev Key', TRUE),
       ('dev-key-acme', 'acme', 'Acme Benchmark Key', TRUE)
ON CONFLICT (key_hash) DO NOTHING;

INSERT INTO campaigns (id, client_id, name, default_channel, fallback_enabled, active)
VALUES ('camp-default', 'default', 'Default Campaign', 'RCS', TRUE, TRUE),
       ('camp-promo-01', 'acme', 'Black Friday RCS', 'RCS', TRUE, TRUE)
ON CONFLICT (id) DO NOTHING;

INSERT INTO templates (id, client_id, name, rcs_payload, sms_fallback_text)
VALUES (
    'tpl-promo-01',
    'acme',
    'Promo Rich Card',
    '{"richCard":{"title":"Oferta Relampago","description":"Ate 50% OFF hoje!"}}'::jsonb,
    'Oferta Relampago: Ate 50% OFF hoje!'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO credit_balances (client_id, balance_units)
VALUES ('default', 10000000),
       ('acme', 10000000)
ON CONFLICT (client_id) DO NOTHING;
