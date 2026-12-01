-- BASTION D1 Schema (Cloudflare SQLite)
CREATE TABLE IF NOT EXISTS scripts (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('temp', 'perm')),
    slug              TEXT NOT NULL,
    title             TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    config_json       TEXT NOT NULL,
    render_mode       TEXT NOT NULL DEFAULT 'dynamic' CHECK (render_mode IN ('dynamic', 'snapshot')),
    script_snapshot   TEXT,
    script_sha256     TEXT NOT NULL,
    access_token_hash TEXT,
    max_hits          INTEGER,
    is_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    hit_count         INTEGER NOT NULL DEFAULT 0,
    version           INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    expires_at        INTEGER,
    last_accessed_at  INTEGER,
    UNIQUE(kind, slug)
);

-- Fast expiration cleanup and active temporary script quota check
CREATE INDEX IF NOT EXISTS idx_scripts_temp_expires
    ON scripts(expires_at)
    WHERE kind = 'temp';

-- Fast permanent scripts listing ordered by latest update
CREATE INDEX IF NOT EXISTS idx_scripts_perm_updated
    ON scripts(updated_at DESC)
    WHERE kind = 'perm';
