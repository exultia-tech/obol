-- 0003_community_moderation.sql
-- Requests + Bounties, Collages, Forums + Polls, Encrypted PMs & StaffPM,
-- Wiki, Reports v2, Audit Trail, and Notifications.

CREATE TABLE requests (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    creator_id          bigint NOT NULL REFERENCES users(id),
    category            text NOT NULL,
    title               text NOT NULL,
    release_year        smallint CHECK (release_year IS NULL OR release_year BETWEEN 1850 AND 2100),
    description_bbcode  text NOT NULL,
    image_url           text NOT NULL DEFAULT '',
    allowed_formats     text[] NOT NULL DEFAULT '{}',
    allowed_encodings   text[] NOT NULL DEFAULT '{}',
    allowed_media       text[] NOT NULL DEFAULT '{}',
    bounty_bytes        bigint NOT NULL DEFAULT 0 CHECK (bounty_bytes >= 0),
    filled_torrent_id   bigint REFERENCES torrents(id) ON DELETE SET NULL,
    filler_id           bigint REFERENCES users(id) ON DELETE SET NULL,
    filled_at           timestamptz,
    search_vec          tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(description_bbcode, ''))) STORED,
    created_at          timestamptz NOT NULL DEFAULT now(),
    deleted_at          timestamptz
);
CREATE INDEX idx_requests_search ON requests USING gin (search_vec) WHERE deleted_at IS NULL;

CREATE TABLE request_votes (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id          bigint NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    bounty_bytes        bigint NOT NULL CHECK (bounty_bytes > 0),
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_request_votes_req ON request_votes(request_id);

CREATE TABLE collages (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id            bigint NOT NULL REFERENCES users(id),
    category            text NOT NULL DEFAULT 'theme',
    name                text NOT NULL,
    description_bbcode  text NOT NULL DEFAULT '',
    is_locked           boolean NOT NULL DEFAULT false,
    max_groups          integer NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now(),
    deleted_at          timestamptz
);

CREATE TABLE collage_items (
    collage_id          bigint NOT NULL REFERENCES collages(id) ON DELETE CASCADE,
    group_id            bigint NOT NULL REFERENCES torrent_groups(id) ON DELETE CASCADE,
    added_by            bigint NOT NULL REFERENCES users(id),
    sort_order          integer NOT NULL DEFAULT 0,
    added_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collage_id, group_id)
);

CREATE TABLE user_bookmarks (
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    object_type         text NOT NULL CHECK (object_type IN ('tgroup', 'artist', 'collage', 'request')),
    object_id           bigint NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, object_type, object_id)
);

CREATE TABLE forum_categories (
    id                  smallint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                text NOT NULL UNIQUE,
    sort_order          smallint NOT NULL DEFAULT 0
);

CREATE TABLE forums (
    id                  smallint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    category_id         smallint NOT NULL REFERENCES forum_categories(id),
    name                text NOT NULL,
    description         text NOT NULL DEFAULT '',
    min_read_rank       smallint NOT NULL DEFAULT 100,
    min_write_rank      smallint NOT NULL DEFAULT 100,
    min_create_rank     smallint NOT NULL DEFAULT 100,
    sort_order          smallint NOT NULL DEFAULT 0
);

INSERT INTO forum_categories (name, sort_order) VALUES ('General', 1) ON CONFLICT DO NOTHING;
INSERT INTO forums (category_id, name, description, min_read_rank, min_write_rank, min_create_rank, sort_order)
SELECT id, 'Site Discussion', 'General archival preservation, swarm coordination, and platform updates', 100, 100, 100, 1
FROM forum_categories WHERE name = 'General' AND NOT EXISTS (SELECT 1 FROM forums);

CREATE TABLE forum_threads (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    forum_id            smallint NOT NULL REFERENCES forums(id) ON DELETE CASCADE,
    author_id           bigint NOT NULL REFERENCES users(id),
    title               text NOT NULL,
    is_locked           boolean NOT NULL DEFAULT false,
    is_sticky           boolean NOT NULL DEFAULT false,
    post_count          integer NOT NULL DEFAULT 0,
    last_post_at        timestamptz NOT NULL DEFAULT now(),
    search_vec          tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(title, ''))) STORED,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_forum_threads_forum ON forum_threads(forum_id, is_sticky DESC, last_post_at DESC);
CREATE INDEX idx_forum_threads_search ON forum_threads USING gin (search_vec);

CREATE TABLE forum_posts (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    thread_id           bigint NOT NULL REFERENCES forum_threads(id) ON DELETE CASCADE,
    author_id           bigint NOT NULL REFERENCES users(id),
    body_bbcode         text NOT NULL,
    edited_by           bigint REFERENCES users(id) ON DELETE SET NULL,
    edited_at           timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_forum_posts_thread ON forum_posts(thread_id, created_at ASC);

CREATE TABLE forum_polls (
    thread_id           bigint PRIMARY KEY REFERENCES forum_threads(id) ON DELETE CASCADE,
    question            text NOT NULL,
    answers             jsonb NOT NULL DEFAULT '[]'::jsonb,
    is_closed           boolean NOT NULL DEFAULT false,
    is_featured         boolean NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE forum_poll_votes (
    thread_id           bigint NOT NULL REFERENCES forum_polls(thread_id) ON DELETE CASCADE,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    answer_index        integer NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (thread_id, user_id)
);

CREATE TABLE pm_conversations (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subject             text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pm_participants (
    conversation_id     bigint NOT NULL REFERENCES pm_conversations(id) ON DELETE CASCADE,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    is_unread           boolean NOT NULL DEFAULT true,
    is_pinned           boolean NOT NULL DEFAULT false,
    is_deleted          boolean NOT NULL DEFAULT false,
    PRIMARY KEY (conversation_id, user_id)
);

CREATE TABLE pm_messages (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    conversation_id     bigint NOT NULL REFERENCES pm_conversations(id) ON DELETE CASCADE,
    sender_id           bigint NOT NULL REFERENCES users(id),
    body_enc            bytea NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE staff_pm_conversations (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject             text NOT NULL,
    assigned_to_id      bigint REFERENCES users(id) ON DELETE SET NULL,
    min_rank_level      smallint NOT NULL DEFAULT 800,
    status              text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'resolved')),
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE staff_pm_messages (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    conversation_id     bigint NOT NULL REFERENCES staff_pm_conversations(id) ON DELETE CASCADE,
    sender_id           bigint NOT NULL REFERENCES users(id),
    body_enc            bytea NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE wiki_articles (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug                citext NOT NULL UNIQUE,
    title               text NOT NULL,
    body_bbcode         text NOT NULL,
    min_read_rank       smallint NOT NULL DEFAULT 100,
    min_edit_rank       smallint NOT NULL DEFAULT 150,
    author_id           bigint NOT NULL REFERENCES users(id),
    revision            integer NOT NULL DEFAULT 1,
    search_vec          tsvector GENERATED ALWAYS AS (to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(body_bbcode, ''))) STORED,
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_wiki_search ON wiki_articles USING gin (search_vec);

CREATE TABLE reports_v2 (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reporter_id         bigint NOT NULL REFERENCES users(id),
    torrent_id          bigint NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    report_type         text NOT NULL,
    user_comment        text NOT NULL,
    resolver_id         bigint REFERENCES users(id) ON DELETE SET NULL,
    staff_comment       text NOT NULL DEFAULT '',
    status              text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'resolved')),
    created_at          timestamptz NOT NULL DEFAULT now(),
    resolved_at         timestamptz
);

CREATE TABLE audit_trail (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    actor_id            bigint REFERENCES users(id) ON DELETE SET NULL,
    event_type          text NOT NULL,
    note                text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_trail_user ON audit_trail(user_id, created_at DESC);
