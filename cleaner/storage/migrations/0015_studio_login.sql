CREATE TABLE studio_access (
    issuer  TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    linked  INTEGER NOT NULL DEFAULT 0 CHECK (linked IN (0, 1)),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, user_id),
    CHECK (linked = 0 OR user_id IS NOT NULL)
);

CREATE TABLE studio_sessions (
    token_hash       TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    issuer           TEXT NOT NULL,
    subject          TEXT NOT NULL,
    access_token_enc BLOB NOT NULL,
    checked_at       TEXT NOT NULL
);

CREATE INDEX studio_sessions_identity ON studio_sessions(issuer, subject);

CREATE TABLE studio_completed_flows (
    state_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE INDEX studio_completed_flows_expiry ON studio_completed_flows(expires_at);
