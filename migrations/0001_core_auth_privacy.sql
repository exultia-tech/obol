-- 0001_core_auth_privacy.sql
-- Clean-sheet PostgreSQL 18 core auth, capability RBAC, DB_KEY envelope encryption,
-- blind HMAC lookups, WebAuthn/TOTP, ASN verification, and self-service expunge.

CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS unaccent;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE user_classes (
    id              smallint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug            text NOT NULL UNIQUE,
    name            text NOT NULL UNIQUE,
    rank_level      smallint NOT NULL UNIQUE,
    is_staff        boolean NOT NULL DEFAULT false,
    is_secondary    boolean NOT NULL DEFAULT false,
    capabilities    text[] NOT NULL DEFAULT '{}'
);

INSERT INTO user_classes (slug, name, rank_level, is_staff, is_secondary, capabilities) VALUES
    ('user',      'User',      100, false, false, ARRAY['torrents:read','torrents:download','requests:read','forums:read','forums:post','pm:send','expunge:request']),
    ('member',    'Member',    150, false, false, ARRAY['torrents:read','torrents:download','torrents:upload','requests:read','requests:create','requests:vote','collages:create','forums:read','forums:post','pm:send','expunge:request']),
    ('power',     'Power User',250, false, false, ARRAY['torrents:read','torrents:download','torrents:upload','torrents:zip','requests:read','requests:create','requests:vote','collages:create','forums:read','forums:post','pm:send','expunge:request']),
    ('donor',     'Donor',     300, false, true,  ARRAY['donor:heart','donor:title','torrents:zip']),
    ('mod',       'Moderator', 800, true,  false, ARRAY['torrents:read','torrents:download','torrents:upload','torrents:edit','torrents:delete','torrents:zip','requests:manage','collages:manage','forums:moderate','reports:handle','users:mod','users:warn','site:disable_ip_history']),
    ('sysop',     'Sysop',     1000,true,  false, ARRAY['*'])
ON CONFLICT (slug) DO NOTHING;

CREATE TABLE users (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username            citext NOT NULL UNIQUE,
    email_enc           bytea NOT NULL,
    email_hmac          bytea NOT NULL UNIQUE,
    password_hash       text NOT NULL,
    passkey_enc         bytea NOT NULL,
    passkey_hmac        bytea NOT NULL UNIQUE,
    primary_class_id    smallint NOT NULL REFERENCES user_classes(id),
    secondary_class_ids smallint[] NOT NULL DEFAULT '{}',
    custom_capabilities text[] NOT NULL DEFAULT '{}',
    enabled             boolean NOT NULL DEFAULT true,
    locked_reason       text,
    enforce_mfa         boolean NOT NULL DEFAULT false,
    disable_ip_history  boolean NOT NULL DEFAULT false,
    title_bbcode        text NOT NULL DEFAULT '',
    avatar_url          text NOT NULL DEFAULT '',
    paranoia            jsonb NOT NULL DEFAULT '[]'::jsonb,
    site_options        jsonb NOT NULL DEFAULT '{}'::jsonb,
    donor_rank          smallint NOT NULL DEFAULT 0,
    donor_icon_link     text NOT NULL DEFAULT '',
    donor_hover_text    text NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_login_at       timestamptz,
    last_access_at      timestamptz,
    deleted_at          timestamptz
);

CREATE TABLE user_stats (
    user_id             bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    uploaded_bytes      bigint NOT NULL DEFAULT 0 CHECK (uploaded_bytes >= 0),
    downloaded_bytes    bigint NOT NULL DEFAULT 0 CHECK (downloaded_bytes >= 0),
    bonus_points        numeric(16, 4) NOT NULL DEFAULT 0 CHECK (bonus_points >= 0),
    fl_tokens           integer NOT NULL DEFAULT 0 CHECK (fl_tokens >= 0),
    invites             integer NOT NULL DEFAULT 0 CHECK (invites >= 0),
    can_leech           boolean NOT NULL DEFAULT true,
    ratio_watch_until   timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_mfa (
    user_id             bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    totp_secret_enc     bytea,
    recovery_hashes     jsonb NOT NULL DEFAULT '[]'::jsonb,
    enabled_at          timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_passkeys (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id       bytea NOT NULL UNIQUE,
    public_key_cose     bytea NOT NULL,
    sign_count          bigint NOT NULL DEFAULT 0,
    label               text NOT NULL DEFAULT 'Passkey',
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_used_at        timestamptz
);

CREATE TABLE user_sessions (
    id                  uuid PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          bytea NOT NULL UNIQUE,
    csrf_secret         bytea NOT NULL,
    ip_enc              bytea NOT NULL,
    ip_hmac             bytea NOT NULL,
    browser             text NOT NULL DEFAULT '',
    os                  text NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    revoked_at          timestamptz
);
CREATE INDEX idx_user_sessions_user ON user_sessions(user_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_user_sessions_expires ON user_sessions(expires_at);

CREATE TABLE user_api_tokens (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                text NOT NULL,
    token_hash          bytea NOT NULL UNIQUE,
    token_prefix        text NOT NULL,
    scopes              text[] NOT NULL DEFAULT ARRAY['torrents:read'],
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_used_at        timestamptz,
    revoked_at          timestamptz,
    UNIQUE (user_id, name)
);

CREATE TABLE login_watch (
    ip_hmac             bytea PRIMARY KEY,
    user_id             bigint REFERENCES users(id) ON DELETE SET NULL,
    attempt_count       integer NOT NULL DEFAULT 0,
    block_count         integer NOT NULL DEFAULT 0,
    blocked_until       timestamptz,
    last_attempt_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ip_bans (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cidr                inet NOT NULL,
    reason              text NOT NULL,
    created_by          bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz
);
CREATE INDEX idx_ip_bans_cidr ON ip_bans USING gist (cidr inet_ops);

CREATE TABLE asn_allocations (
    cidr                inet PRIMARY KEY,
    asn                 bigint NOT NULL,
    org_name            text NOT NULL DEFAULT '',
    country_code        char(2) NOT NULL DEFAULT 'XX'
);
CREATE INDEX idx_asn_alloc_cidr ON asn_allocations USING gist (cidr inet_ops);

CREATE TABLE user_known_asns (
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asn                 bigint NOT NULL,
    verified_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, asn)
);

CREATE TABLE user_asn_challenges (
    token_hash          bytea PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asn                 bigint NOT NULL,
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz
);

CREATE TABLE ip_history (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_enc              bytea NOT NULL,
    ip_hmac             bytea NOT NULL,
    seen_at             timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL DEFAULT (now() + interval '90 days')
);
CREATE INDEX idx_ip_history_user ON ip_history(user_id, seen_at DESC);
CREATE INDEX idx_ip_history_hmac ON ip_history(ip_hmac);
CREATE INDEX idx_ip_history_expires ON ip_history(expires_at);

CREATE TABLE email_history (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email_enc           bytea NOT NULL,
    email_hmac          bytea NOT NULL,
    changed_by          bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz
);
CREATE INDEX idx_email_history_user ON email_history(user_id, created_at DESC);

CREATE TABLE expunge_requests (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_type         text NOT NULL CHECK (target_type IN ('ip', 'email', 'download_history', 'all_pii')),
    target_hmac         bytea,
    reason              text NOT NULL DEFAULT '',
    status              text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
    handled_by          bigint REFERENCES users(id) ON DELETE SET NULL,
    handled_note        text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    handled_at          timestamptz
);
CREATE INDEX idx_expunge_pending ON expunge_requests(status, created_at) WHERE status = 'pending';
