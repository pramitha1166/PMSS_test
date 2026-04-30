-- F16: Tamper-evident audit log (hash-chained).
--
-- NOTE: console-api currently relies on JPA ddl-auto=update for schema
-- management.  This file is checked in so that the canonical schema is
-- version-controlled and ready to be picked up once Flyway is enabled
-- across the backend modules.

CREATE TABLE IF NOT EXISTS audit_log (
    id            UUID         PRIMARY KEY,
    org_id        UUID,
    actor_email   VARCHAR(255) NOT NULL,
    actor_ip      VARCHAR(64),
    action        VARCHAR(50)  NOT NULL,
    resource_type VARCHAR(50)  NOT NULL,
    resource_id   VARCHAR(255),
    details       TEXT,
    created_at    TIMESTAMPTZ  NOT NULL,
    prev_hash     CHAR(64),
    curr_hash     CHAR(64),
    CONSTRAINT uq_audit_chain UNIQUE (prev_hash, curr_hash)
);

CREATE INDEX IF NOT EXISTS idx_audit_org         ON audit_log (org_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor       ON audit_log (actor_email);
CREATE INDEX IF NOT EXISTS idx_audit_created     ON audit_log (created_at);
-- O(1) tail fetch for the hash-chain append path.
CREATE INDEX IF NOT EXISTS idx_audit_created_desc ON audit_log (created_at DESC);
