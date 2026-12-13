-- 0002_torrents_search_economy.sql
-- Single-DB PostgreSQL 18 catalog, canonical `info_bytes` torrent storage,
-- tsvector + pg_trgm search, snatch/token/bonus economy, and txid-deduplicated donations.

CREATE TABLE artists (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                text NOT NULL,
    image_url           text NOT NULL DEFAULT '',
    body_bbcode         text NOT NULL DEFAULT '',
    vanity_house        boolean NOT NULL DEFAULT false,
    search_vec          tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(name, ''))) STORED,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_artists_search ON artists USING gin (search_vec);
CREATE INDEX idx_artists_trgm ON artists USING gin (name gin_trgm_ops);

CREATE TABLE torrent_groups (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    category            text NOT NULL CHECK (category IN ('datasets', 'software', 'documents', 'preservation', 'music', 'applications', 'ebooks', 'audiobooks', 'elearning', 'comedy', 'comics')),
    release_type        text NOT NULL DEFAULT 'archive',
    name                text NOT NULL,
    release_year        smallint CHECK (release_year IS NULL OR release_year BETWEEN 1850 AND 2100),
    record_label        text NOT NULL DEFAULT '',
    catalogue_number    text NOT NULL DEFAULT '',
    wiki_body_bbcode    text NOT NULL DEFAULT '',
    wiki_image_url      text NOT NULL DEFAULT '',
    attrs               text[] NOT NULL DEFAULT '{}',
    search_text         text NOT NULL DEFAULT '',
    search_vec          tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(name, '')), 'A') ||
        setweight(to_tsvector('simple', coalesce(record_label, '') || ' ' || coalesce(catalogue_number, '') || ' ' || coalesce(search_text, '')), 'B')
    ) STORED,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    deleted_at          timestamptz
);
CREATE INDEX idx_tgroups_search ON torrent_groups USING gin (search_vec) WHERE deleted_at IS NULL;
CREATE INDEX idx_tgroups_name_trgm ON torrent_groups USING gin (name gin_trgm_ops) WHERE deleted_at IS NULL;
CREATE INDEX idx_tgroups_year ON torrent_groups(release_year) WHERE deleted_at IS NULL;

CREATE TABLE tgroup_artists (
    group_id            bigint NOT NULL REFERENCES torrent_groups(id) ON DELETE CASCADE,
    artist_id           bigint NOT NULL REFERENCES artists(id) ON DELETE CASCADE,
    role                text NOT NULL CHECK (role IN ('main', 'guest', 'remixer', 'composer', 'conductor', 'dj', 'producer')),
    PRIMARY KEY (group_id, artist_id, role)
);

CREATE TABLE tags (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                citext NOT NULL UNIQUE,
    is_official         boolean NOT NULL DEFAULT false,
    usage_count         integer NOT NULL DEFAULT 0,
    created_by          bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tag_aliases (
    bad_tag             citext PRIMARY KEY,
    canonical_tag_id    bigint NOT NULL REFERENCES tags(id) ON DELETE CASCADE
);

CREATE TABLE tgroup_tags (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id            bigint NOT NULL REFERENCES torrent_groups(id) ON DELETE CASCADE,
    tag_id              bigint NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    score               integer NOT NULL DEFAULT 0,
    added_by            bigint REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE (group_id, tag_id)
);

CREATE TABLE tgroup_tag_votes (
    tgroup_tag_id       bigint NOT NULL REFERENCES tgroup_tags(id) ON DELETE CASCADE,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    vote                smallint NOT NULL CHECK (vote IN (-1, 1)),
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tgroup_tag_id, user_id)
);

CREATE TABLE torrents (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id            bigint NOT NULL REFERENCES torrent_groups(id) ON DELETE CASCADE,
    uploader_id         bigint NOT NULL REFERENCES users(id),
    infohash            bytea NOT NULL UNIQUE CHECK (octet_length(infohash) = 20),
    -- Canonical raw bencoded `info` dictionary bytes (private=1 and tracker source already baked in).
    -- Enables O(1) download splicing without re-bencoding `pieces`.
    info_bytes          bytea NOT NULL,
    media               text NOT NULL DEFAULT 'Mirror',
    format              text NOT NULL DEFAULT 'Parquet',
    encoding            text NOT NULL DEFAULT 'Zstd',
    remastered          boolean NOT NULL DEFAULT false,
    remaster_year       smallint CHECK (remaster_year IS NULL OR remaster_year BETWEEN 1850 AND 2100),
    remaster_title      text NOT NULL DEFAULT '',
    remaster_label      text NOT NULL DEFAULT '',
    remaster_catalogue  text NOT NULL DEFAULT '',
    is_scene            boolean NOT NULL DEFAULT false,
    size_bytes          bigint NOT NULL CHECK (size_bytes > 0),
    file_count          integer NOT NULL DEFAULT 1 CHECK (file_count > 0),
    file_list           jsonb NOT NULL DEFAULT '[]'::jsonb,
    description_bbcode  text NOT NULL DEFAULT '',
    has_log             boolean NOT NULL DEFAULT false,
    log_score           smallint NOT NULL DEFAULT 0,
    log_checksum_ok     boolean NOT NULL DEFAULT false,
    has_cue             boolean NOT NULL DEFAULT false,
    freeleech_type      text NOT NULL DEFAULT 'none' CHECK (freeleech_type IN ('none', 'freeleech', 'neutral')),
    seeders             integer NOT NULL DEFAULT 0,
    leechers            integer NOT NULL DEFAULT 0,
    snatched            integer NOT NULL DEFAULT 0,
    last_seeded_at      timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    deleted_at          timestamptz,
    delete_reason       text
);
CREATE INDEX idx_torrents_group ON torrents(group_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_torrents_uploader ON torrents(uploader_id) WHERE deleted_at IS NULL;

CREATE TABLE verification_logs (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    torrent_id          bigint NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    sha256              bytea NOT NULL,
    verifier            text NOT NULL DEFAULT 'unknown',
    score               smallint NOT NULL DEFAULT 0,
    checksum_ok         boolean NOT NULL DEFAULT false,
    details             jsonb NOT NULL DEFAULT '[]'::jsonb,
    raw_text            text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE freeleech_tokens (
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    torrent_id          bigint NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    expires_at          timestamptz NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, torrent_id)
);

CREATE TABLE snatches (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    torrent_id          bigint NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_hmac             bytea NOT NULL,
    snatched_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (torrent_id, user_id)
);
CREATE INDEX idx_snatches_user ON snatches(user_id, snatched_at DESC);

CREATE TABLE bonus_items (
    id                  smallint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug                text NOT NULL UNIQUE,
    label               text NOT NULL,
    cost_points         numeric(16, 4) NOT NULL CHECK (cost_points > 0),
    effect_type         text NOT NULL,
    effect_value        integer NOT NULL DEFAULT 1,
    enabled             boolean NOT NULL DEFAULT true
);

INSERT INTO bonus_items (slug, label, cost_points, effect_type, effect_value) VALUES
    ('token-1',      '1 Sponsored Bandwidth Grant',   100.0,  'add_tokens', 1),
    ('token-10',     '10 Sponsored Bandwidth Grants', 900.0,  'add_tokens', 10),
    ('invite-1',     '1 Contributor Invite',          5000.0, 'add_invite', 1),
    ('custom-title', 'Custom Steward Title',          2500.0, 'unlock_title', 1)
ON CONFLICT (slug) DO UPDATE SET label = EXCLUDED.label;

CREATE TABLE bonus_purchases (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_id             smallint NOT NULL REFERENCES bonus_items(id),
    cost_points         numeric(16, 4) NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE deposit_addresses (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    chain               text NOT NULL CHECK (chain IN ('btc', 'xmr')),
    address             text NOT NULL,
    active              boolean NOT NULL DEFAULT true,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (chain, address)
);

CREATE TABLE donations (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    chain               text NOT NULL CHECK (chain IN ('btc', 'xmr', 'manual')),
    txid                text NOT NULL,
    amount_native       numeric(24, 12) NOT NULL CHECK (amount_native > 0),
    amount_eur          numeric(12, 2) NOT NULL CHECK (amount_eur > 0),
    rank_awarded        smallint NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (chain, txid)
);
