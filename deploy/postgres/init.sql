-- PostgreSQL 16 ACID OLTP Schema for Motor RCS/SMS

CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    rate_limit_tps INTEGER NOT NULL DEFAULT 10000,
    billing_regime TEXT NOT NULL DEFAULT 'prepaid',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS billing_regime TEXT NOT NULL DEFAULT 'prepaid';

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

CREATE TABLE IF NOT EXISTS brands (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    archived_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    brand_id TEXT REFERENCES brands(id) ON DELETE SET NULL,
    gw_id TEXT NOT NULL,
    name TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'google',
    status TEXT NOT NULL DEFAULT 'active',
    enabled_fallback BOOLEAN NOT NULL DEFAULT TRUE,
    sms_sender_id TEXT,
    billing_config TEXT NOT NULL DEFAULT 'conversational',
    launch_state TEXT NOT NULL DEFAULT 'unlaunched',
    launch_details JSONB NOT NULL DEFAULT '{}'::jsonb,
    launch_synced_at TIMESTAMPTZ,
    archived_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS agents_gw_id_idx ON agents (gw_id);

CREATE TABLE IF NOT EXISTS optouts (
    account_id TEXT NOT NULL DEFAULT '*',
    msisdn_hash BIGINT NOT NULL,
    msisdn TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'rcs',
    reason TEXT NOT NULL DEFAULT 'keyword',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, msisdn_hash)
);

ALTER TABLE optouts
    ADD COLUMN IF NOT EXISTS account_id TEXT NOT NULL DEFAULT '*';

CREATE TABLE IF NOT EXISTS billing_entries (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    billing_day DATE NOT NULL,
    billing_type TEXT NOT NULL,
    regime TEXT NOT NULL,
    quantity BIGINT NOT NULL,
    amount_cents BIGINT NOT NULL,
    charged_cents BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    settled_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS billing_entries_account_day_idx
    ON billing_entries (account_id, billing_day);

CREATE TABLE IF NOT EXISTS client_callbacks (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    webhook_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS client_callbacks_status_available_idx
    ON client_callbacks (status, available_at);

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

INSERT INTO brands (id, name, display_name, account_id)
VALUES ('brand-default', 'default-brand', 'Default Brand', 'default')
ON CONFLICT (id) DO NOTHING;

INSERT INTO agents (
    id,
    account_id,
    brand_id,
    gw_id,
    name,
    provider,
    status,
    enabled_fallback,
    billing_config,
    launch_state
)
VALUES (
    'agent-default',
    'default',
    'brand-default',
    'agent-default-gw',
    'Default RBM Agent',
    'google',
    'active',
    TRUE,
    'conversational',
    'unlaunched'
)
ON CONFLICT (id) DO NOTHING;
