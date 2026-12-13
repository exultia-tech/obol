use super::*;
use obol_core::crypto::sha256_bytes;
use sqlx::{PgPool, Row};
use std::collections::HashMap;

/// Production PostgreSQL 18 store backed by `sqlx::PgPool` matching `migrations/0001..0004.sql`.
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn db_err(e: sqlx::Error) -> ObolError {
    ObolError::Validation(format!("database error: {e}"))
}

#[async_trait]
impl ObolStore for PgStore {
    async fn class_by_id(&self, id: i16) -> Result<UserClass, ObolError> {
        let row = sqlx::query(
            "SELECT id, slug, name, rank_level, is_staff, capabilities FROM user_classes WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ObolError::NotFound(format!("user class {id}")))?;
        Ok(UserClass {
            id: row.get("id"),
            slug: row.get("slug"),
            name: row.get("name"),
            rank_level: row.get("rank_level"),
            is_staff: row.get("is_staff"),
            capabilities: row.get("capabilities"),
        })
    }

    async fn create_user(
        &self,
        username: &str,
        email_enc: Vec<u8>,
        email_hmac: Vec<u8>,
        password_hash: String,
        passkey_enc: Vec<u8>,
        passkey_hmac: Vec<u8>,
    ) -> Result<UserRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        let slug = if count == 0 { "sysop" } else { "member" };
        let class_id: i16 = sqlx::query_scalar("SELECT id FROM user_classes WHERE slug = $1")
            .bind(slug)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;

        let uid: i64 = sqlx::query_scalar(
            "INSERT INTO users (username, email_enc, email_hmac, password_hash, passkey_enc, passkey_hmac, primary_class_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
        )
        .bind(username)
        .bind(&email_enc)
        .bind(&email_hmac)
        .bind(&password_hash)
        .bind(&passkey_enc)
        .bind(&passkey_hmac)
        .bind(class_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query("INSERT INTO user_stats (user_id, uploaded_bytes, fl_tokens) VALUES ($1, $2, 2)")
            .bind(uid)
            .bind(10i64 * 1024 * 1024 * 1024)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        self.find_user_by_id(uid)
            .await?
            .ok_or_else(|| ObolError::NotFound("created user".into()))
    }

    async fn find_user_by_id(&self, id: i64) -> Result<Option<UserRecord>, ObolError> {
        let row = sqlx::query(
            "SELECT u.id, u.username::text, u.email_enc, u.email_hmac, u.password_hash, u.passkey_enc, u.passkey_hmac,
                    u.primary_class_id, u.custom_capabilities, u.enabled, u.locked_reason, u.enforce_mfa,
                    u.disable_ip_history, u.title_bbcode, u.paranoia, u.donor_rank, u.donor_icon_link,
                    u.donor_hover_text, u.created_at,
                    s.uploaded_bytes, s.downloaded_bytes, s.bonus_points::float8 AS bonus_points, s.fl_tokens, s.invites, s.can_leech,
                    m.totp_secret_enc, COALESCE(m.recovery_hashes, '[]'::jsonb) AS recovery_hashes
             FROM users u
             JOIN user_stats s ON s.user_id = u.id
             LEFT JOIN user_mfa m ON m.user_id = u.id
             WHERE u.id = $1 AND u.deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(row_to_user))
    }

    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, ObolError> {
        let id: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE username = $1 AND deleted_at IS NULL")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        match id {
            Some(uid) => self.find_user_by_id(uid).await,
            None => Ok(None),
        }
    }

    async fn find_user_by_email_hmac(&self, email_hmac: &[u8]) -> Result<Option<UserRecord>, ObolError> {
        let id: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE email_hmac = $1 AND deleted_at IS NULL")
            .bind(email_hmac)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        match id {
            Some(uid) => self.find_user_by_id(uid).await,
            None => Ok(None),
        }
    }

    async fn set_totp(&self, user_id: i64, totp_enc: Vec<u8>, recovery_hashes: Vec<String>) -> Result<(), ObolError> {
        sqlx::query(
            "INSERT INTO user_mfa (user_id, totp_secret_enc, recovery_hashes, enabled_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (user_id) DO UPDATE SET totp_secret_enc = EXCLUDED.totp_secret_enc,
                recovery_hashes = EXCLUDED.recovery_hashes, enabled_at = now(), updated_at = now()",
        )
        .bind(user_id)
        .bind(totp_enc)
        .bind(serde_json::json!(recovery_hashes))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn consume_recovery_hash(&self, user_id: i64, index: usize) -> Result<(), ObolError> {
        sqlx::query("UPDATE user_mfa SET recovery_hashes = recovery_hashes - $2, updated_at = now() WHERE user_id = $1")
            .bind(user_id)
            .bind(index as i32)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn is_ip_banned(&self, ip_str: &str) -> Result<bool, ObolError> {
        let hit: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM ip_bans WHERE cidr >>= $1::inet AND (expires_at IS NULL OR expires_at > now()) LIMIT 1",
        )
        .bind(ip_str)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(hit.is_some())
    }

    async fn get_login_watch(&self, ip_hmac: &[u8]) -> Result<LoginWatchState, ObolError> {
        let row = sqlx::query("SELECT attempt_count, block_count, blocked_until FROM login_watch WHERE ip_hmac = $1")
            .bind(ip_hmac)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(match row {
            Some(r) => LoginWatchState {
                attempt_count: r.get::<i32, _>("attempt_count") as u32,
                block_count: r.get::<i32, _>("block_count") as u32,
                blocked_until: r.get("blocked_until"),
            },
            None => LoginWatchState::default(),
        })
    }

    async fn save_login_watch(&self, ip_hmac: &[u8], user_id: Option<i64>, state: &LoginWatchState) -> Result<(), ObolError> {
        sqlx::query(
            "INSERT INTO login_watch (ip_hmac, user_id, attempt_count, block_count, blocked_until, last_attempt_at)
             VALUES ($1, $2, $3, $4, $5, now())
             ON CONFLICT (ip_hmac) DO UPDATE SET user_id = EXCLUDED.user_id,
                attempt_count = EXCLUDED.attempt_count, block_count = EXCLUDED.block_count,
                blocked_until = EXCLUDED.blocked_until, last_attempt_at = now()",
        )
        .bind(ip_hmac)
        .bind(user_id)
        .bind(state.attempt_count as i32)
        .bind(state.block_count as i32)
        .bind(state.blocked_until)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn is_asn_known(&self, user_id: i64, ip_str: &str) -> Result<(bool, Option<i64>), ObolError> {
        let asn: Option<i64> = sqlx::query_scalar(
            "SELECT asn FROM asn_allocations WHERE cidr >>= $1::inet ORDER BY masklen(cidr) DESC LIMIT 1",
        )
        .bind(ip_str)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(asn_val) = asn else {
            return Ok((true, None));
        };
        let has_any: bool = sqlx::query_scalar("SELECT exists(SELECT 1 FROM user_known_asns WHERE user_id = $1)")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;
        if !has_any {
            return Ok((true, Some(asn_val)));
        }
        let known: bool = sqlx::query_scalar(
            "SELECT exists(SELECT 1 FROM user_known_asns WHERE user_id = $1 AND asn = $2)",
        )
        .bind(user_id)
        .bind(asn_val)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok((known, Some(asn_val)))
    }

    async fn trust_asn(&self, user_id: i64, asn: i64) -> Result<(), ObolError> {
        sqlx::query("INSERT INTO user_known_asns (user_id, asn) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(user_id)
            .bind(asn)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn record_ip_history(&self, user_id: i64, ip_enc: Vec<u8>, ip_hmac: Vec<u8>) -> Result<(), ObolError> {
        sqlx::query("INSERT INTO ip_history (user_id, ip_enc, ip_hmac) VALUES ($1, $2, $3)")
            .bind(user_id)
            .bind(ip_enc)
            .bind(ip_hmac)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn list_ip_history(&self, user_id: i64) -> Result<Vec<IpHistoryRecord>, ObolError> {
        let rows = sqlx::query("SELECT id, user_id, ip_enc, ip_hmac, seen_at, expires_at FROM ip_history WHERE user_id = $1 ORDER BY seen_at DESC LIMIT 200")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| IpHistoryRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                ip_enc: r.get("ip_enc"),
                ip_hmac: r.get("ip_hmac"),
                seen_at: r.get("seen_at"),
                expires_at: r.get("expires_at"),
            })
            .collect())
    }

    async fn create_session(&self, s: SessionRecord) -> Result<(), ObolError> {
        sqlx::query(
            "INSERT INTO user_sessions (id, user_id, token_hash, csrf_secret, ip_enc, ip_hmac, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(s.id)
        .bind(s.user_id)
        .bind(s.token_hash)
        .bind(s.csrf_secret)
        .bind(s.ip_enc)
        .bind(s.ip_hmac)
        .bind(s.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn find_session_by_token_hash(&self, token_hash: &[u8]) -> Result<Option<SessionRecord>, ObolError> {
        let r = sqlx::query(
            "SELECT id, user_id, token_hash, csrf_secret, ip_enc, ip_hmac, expires_at, revoked_at
             FROM user_sessions WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(r.map(|row| SessionRecord {
            id: row.get("id"),
            user_id: row.get("user_id"),
            token_hash: row.get("token_hash"),
            csrf_secret: row.get("csrf_secret"),
            ip_enc: row.get("ip_enc"),
            ip_hmac: row.get("ip_hmac"),
            expires_at: row.get("expires_at"),
            revoked_at: row.get("revoked_at"),
        }))
    }

    async fn revoke_session(&self, id: Uuid) -> Result<(), ObolError> {
        sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn create_api_token(&self, user_id: i64, name: &str, token_hash: Vec<u8>, prefix: &str, scopes: Vec<String>) -> Result<ApiTokenRecord, ObolError> {
        let r = sqlx::query(
            "INSERT INTO user_api_tokens (user_id, name, token_hash, token_prefix, scopes)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, user_id, name, token_hash, token_prefix, scopes, created_at, revoked_at",
        )
        .bind(user_id)
        .bind(name)
        .bind(token_hash)
        .bind(prefix)
        .bind(scopes)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(ApiTokenRecord {
            id: r.get("id"),
            user_id: r.get("user_id"),
            name: r.get("name"),
            token_hash: r.get("token_hash"),
            token_prefix: r.get("token_prefix"),
            scopes: r.get("scopes"),
            created_at: r.get("created_at"),
            revoked_at: r.get("revoked_at"),
        })
    }

    async fn find_api_token_by_hash(&self, token_hash: &[u8]) -> Result<Option<ApiTokenRecord>, ObolError> {
        let r = sqlx::query(
            "SELECT id, user_id, name, token_hash, token_prefix, scopes, created_at, revoked_at
             FROM user_api_tokens WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(r.map(|row| ApiTokenRecord {
            id: row.get("id"),
            user_id: row.get("user_id"),
            name: row.get("name"),
            token_hash: row.get("token_hash"),
            token_prefix: row.get("token_prefix"),
            scopes: row.get("scopes"),
            created_at: row.get("created_at"),
            revoked_at: row.get("revoked_at"),
        }))
    }

    async fn list_api_tokens(&self, user_id: i64) -> Result<Vec<ApiTokenRecord>, ObolError> {
        let rows = sqlx::query(
            "SELECT id, user_id, name, token_hash, token_prefix, scopes, created_at, revoked_at
             FROM user_api_tokens WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|row| ApiTokenRecord {
                id: row.get("id"),
                user_id: row.get("user_id"),
                name: row.get("name"),
                token_hash: row.get("token_hash"),
                token_prefix: row.get("token_prefix"),
                scopes: row.get("scopes"),
                created_at: row.get("created_at"),
                revoked_at: row.get("revoked_at"),
            })
            .collect())
    }

    async fn revoke_api_token(&self, user_id: i64, token_id: i64) -> Result<bool, ObolError> {
        let res = sqlx::query(
            "UPDATE user_api_tokens SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(token_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_torrent(&self, input: CreateTorrentInput) -> Result<(TorrentGroupRecord, TorrentRecord), ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let gid = match input.group_id {
            Some(id) => id,
            None => sqlx::query_scalar(
                "INSERT INTO torrent_groups (category, release_type, name, release_year, record_label, catalogue_number, search_text)
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
            )
            .bind(&input.category)
            .bind(&input.release_type)
            .bind(&input.group_name)
            .bind(input.release_year)
            .bind(&input.record_label)
            .bind(&input.catalogue_number)
            .bind(input.tags.join(" "))
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?,
        };

        for tag_name in &input.tags {
            let tag_id: i64 = sqlx::query_scalar(
                "INSERT INTO tags (name, usage_count, created_by) VALUES ($1, 1, $2)
                 ON CONFLICT (name) DO UPDATE SET usage_count = tags.usage_count + 1 RETURNING id",
            )
            .bind(tag_name)
            .bind(input.uploader_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;

            sqlx::query(
                "INSERT INTO tgroup_tags (group_id, tag_id, score, added_by) VALUES ($1, $2, 1, $3)
                 ON CONFLICT (group_id, tag_id) DO NOTHING",
            )
            .bind(gid)
            .bind(tag_id)
            .bind(input.uploader_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        let tid: i64 = sqlx::query_scalar(
            "INSERT INTO torrents (group_id, uploader_id, infohash, info_bytes, media, format, encoding,
                 remastered, remaster_year, remaster_title, size_bytes, file_count, file_list, has_log, log_score, log_checksum_ok)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) RETURNING id",
        )
        .bind(gid)
        .bind(input.uploader_id)
        .bind(input.infohash.as_slice())
        .bind(&input.info_bytes)
        .bind(&input.media)
        .bind(&input.format)
        .bind(&input.encoding)
        .bind(input.remastered)
        .bind(input.remaster_year)
        .bind(&input.remaster_title)
        .bind(input.size_bytes)
        .bind(input.file_list.len() as i32)
        .bind(serde_json::json!(input.file_list))
        .bind(input.has_log)
        .bind(input.log_score)
        .bind(input.log_checksum_ok)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        let (group, tors) = self
            .find_group(gid)
            .await?
            .ok_or_else(|| ObolError::NotFound("created group".into()))?;
        let tor = tors
            .into_iter()
            .find(|t| t.id == tid)
            .ok_or_else(|| ObolError::NotFound("created torrent".into()))?;
        Ok((group, tor))
    }

    async fn search_torrents(&self, query: &str, category: Option<&str>, _tag: Option<&str>) -> Result<Vec<(TorrentGroupRecord, Vec<TorrentRecord>)>, ObolError> {
        let rows = sqlx::query(
            "SELECT id FROM torrent_groups
             WHERE deleted_at IS NULL
               AND ($1 = '' OR search_vec @@ websearch_to_tsquery('simple', $1) OR name % $1)
               AND ($2::text IS NULL OR category = $2)
             ORDER BY created_at DESC LIMIT 50",
        )
        .bind(query.trim())
        .bind(category.filter(|c| !c.is_empty()))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut results = Vec::new();
        for r in rows {
            if let Some(pair) = self.find_group(r.get("id")).await? {
                results.push(pair);
            }
        }
        Ok(results)
    }

    async fn find_group(&self, group_id: i64) -> Result<Option<(TorrentGroupRecord, Vec<TorrentRecord>)>, ObolError> {
        let g = sqlx::query(
            "SELECT id, category, release_type, name, release_year, record_label, catalogue_number,
                    wiki_body_bbcode, wiki_image_url, created_at
             FROM torrent_groups WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(group_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(gr) = g else { return Ok(None); };

        let tags: Vec<String> = sqlx::query_scalar(
            "SELECT t.name::text FROM tgroup_tags tt JOIN tags t ON t.id = tt.tag_id WHERE tt.group_id = $1",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let trows = sqlx::query(
            "SELECT id, group_id, uploader_id, infohash, info_bytes, media, format, encoding,
                    remastered, remaster_year, remaster_title, size_bytes, file_list, has_log,
                    log_score, log_checksum_ok, freeleech_type, seeders, leechers, snatched, created_at, deleted_at
             FROM torrents WHERE group_id = $1 AND deleted_at IS NULL ORDER BY id ASC",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(Some((
            TorrentGroupRecord {
                id: gr.get("id"),
                category: gr.get("category"),
                release_type: gr.get("release_type"),
                name: gr.get("name"),
                release_year: gr.get("release_year"),
                record_label: gr.get("record_label"),
                catalogue_number: gr.get("catalogue_number"),
                wiki_body_bbcode: gr.get("wiki_body_bbcode"),
                wiki_image_url: gr.get("wiki_image_url"),
                tags,
                created_at: gr.get("created_at"),
            },
            trows.into_iter().map(row_to_torrent).collect(),
        )))
    }

    async fn find_torrent(&self, torrent_id: i64) -> Result<Option<TorrentRecord>, ObolError> {
        let row = sqlx::query(
            "SELECT id, group_id, uploader_id, infohash, info_bytes, media, format, encoding,
                    remastered, remaster_year, remaster_title, size_bytes, file_list, has_log,
                    log_score, log_checksum_ok, freeleech_type, seeders, leechers, snatched, created_at, deleted_at
             FROM torrents WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(torrent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(row_to_torrent))
    }

    async fn activate_fl_token(&self, user_id: i64, torrent_id: i64, expires_at: DateTime<Utc>) -> Result<(), ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let res = sqlx::query(
            "INSERT INTO freeleech_tokens (user_id, torrent_id, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT (user_id, torrent_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(torrent_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if res.rows_affected() > 0 {
            let dec = sqlx::query("UPDATE user_stats SET fl_tokens = fl_tokens - 1 WHERE user_id = $1 AND fl_tokens > 0")
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            if dec.rows_affected() == 0 {
                return Err(ObolError::Validation("no freeleech tokens remaining".into()));
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn has_active_fl_token(&self, user_id: i64, torrent_id: i64, now: DateTime<Utc>) -> Result<bool, ObolError> {
        let exists: bool = sqlx::query_scalar(
            "SELECT exists(SELECT 1 FROM freeleech_tokens WHERE user_id = $1 AND torrent_id = $2 AND expires_at > $3)",
        )
        .bind(user_id)
        .bind(torrent_id)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(exists)
    }

    async fn rename_tag(&self, old_name: &str, new_name: &str) -> Result<u64, ObolError> {
        let res = sqlx::query("UPDATE tags SET name = $2 WHERE name = $1")
            .bind(old_name)
            .bind(new_name)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected())
    }

    async fn create_request(&self, creator_id: i64, category: &str, title: &str, year: Option<i16>, desc: &str, bounty_bytes: i64) -> Result<RequestRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let upd = sqlx::query("UPDATE user_stats SET uploaded_bytes = uploaded_bytes - $2 WHERE user_id = $1 AND uploaded_bytes >= $2")
            .bind(creator_id)
            .bind(bounty_bytes)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if upd.rows_affected() == 0 {
            return Err(ObolError::Validation("insufficient upload buffer".into()));
        }
        let r = sqlx::query(
            "INSERT INTO requests (creator_id, category, title, release_year, description_bbcode, bounty_bytes)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id, creator_id, category, title, release_year, description_bbcode, bounty_bytes, filled_torrent_id, filler_id, created_at",
        )
        .bind(creator_id)
        .bind(category)
        .bind(title)
        .bind(year)
        .bind(desc)
        .bind(bounty_bytes)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let rid: i64 = r.get("id");
        sqlx::query("INSERT INTO request_votes (request_id, user_id, bounty_bytes) VALUES ($1, $2, $3)")
            .bind(rid)
            .bind(creator_id)
            .bind(bounty_bytes)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(row_to_request(r))
    }

    async fn vote_request(&self, request_id: i64, user_id: i64, bounty_bytes: i64) -> Result<RequestRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let upd = sqlx::query("UPDATE user_stats SET uploaded_bytes = uploaded_bytes - $2 WHERE user_id = $1 AND uploaded_bytes >= $2")
            .bind(user_id)
            .bind(bounty_bytes)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if upd.rows_affected() == 0 {
            return Err(ObolError::Validation("insufficient upload buffer".into()));
        }
        sqlx::query("INSERT INTO request_votes (request_id, user_id, bounty_bytes) VALUES ($1, $2, $3)")
            .bind(request_id)
            .bind(user_id)
            .bind(bounty_bytes)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let r = sqlx::query(
            "UPDATE requests SET bounty_bytes = bounty_bytes + $2 WHERE id = $1
             RETURNING id, creator_id, category, title, release_year, description_bbcode, bounty_bytes, filled_torrent_id, filler_id, created_at",
        )
        .bind(request_id)
        .bind(bounty_bytes)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(row_to_request(r))
    }

    async fn remove_request_bounty(&self, request_id: i64, user_id: i64, actor_id: i64) -> Result<i64, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let removed: Option<i64> = sqlx::query_scalar(
            "WITH deleted AS (
                DELETE FROM request_votes WHERE request_id = $1 AND user_id = $2 RETURNING bounty_bytes
             ) SELECT coalesce(sum(bounty_bytes), 0)::bigint FROM deleted",
        )
        .bind(request_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let amount = removed.unwrap_or(0);
        if amount > 0 {
            sqlx::query("UPDATE requests SET bounty_bytes = greatest(0, bounty_bytes - $2) WHERE id = $1")
                .bind(request_id)
                .bind(amount)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            sqlx::query("INSERT INTO audit_trail (user_id, actor_id, event_type, note) VALUES ($1, $2, 'request_bounty_removed', $3)")
                .bind(user_id)
                .bind(actor_id)
                .bind(format!("Removed {amount}b bounty on request #{request_id}"))
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(amount)
    }

    async fn find_request(&self, request_id: i64) -> Result<Option<RequestRecord>, ObolError> {
        let r = sqlx::query(
            "SELECT id, creator_id, category, title, release_year, description_bbcode, bounty_bytes, filled_torrent_id, filler_id, created_at
             FROM requests WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(r.map(row_to_request))
    }

    async fn list_requests(&self, query: &str) -> Result<Vec<RequestRecord>, ObolError> {
        let q = query.trim();
        let rows = sqlx::query(
            "SELECT id, creator_id, category, title, release_year, description_bbcode, bounty_bytes, filled_torrent_id, filler_id, created_at
             FROM requests
             WHERE deleted_at IS NULL AND ($1 = '' OR title ILIKE '%' || $1 || '%')
             ORDER BY bounty_bytes DESC, id DESC LIMIT 50",
        )
        .bind(q)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(row_to_request).collect())
    }

    async fn create_collage(&self, owner_id: i64, category: &str, name: &str, desc: &str) -> Result<CollageRecord, ObolError> {
        let r = sqlx::query(
            "INSERT INTO collages (owner_id, category, name, description_bbcode)
             VALUES ($1, $2, $3, $4) RETURNING id, owner_id, category, name, description_bbcode, is_locked, created_at",
        )
        .bind(owner_id)
        .bind(category)
        .bind(name)
        .bind(desc)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(CollageRecord {
            id: r.get("id"),
            owner_id: r.get("owner_id"),
            category: r.get("category"),
            name: r.get("name"),
            description_bbcode: r.get("description_bbcode"),
            group_ids: vec![],
            is_locked: r.get("is_locked"),
            created_at: r.get("created_at"),
        })
    }

    async fn add_collage_group(&self, collage_id: i64, group_id: i64, user_id: i64) -> Result<(), ObolError> {
        sqlx::query("INSERT INTO collage_items (collage_id, group_id, added_by) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(collage_id)
            .bind(group_id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn list_collages(&self) -> Result<Vec<CollageRecord>, ObolError> {
        let rows = sqlx::query(
            "SELECT c.id, c.owner_id, c.category, c.name, c.description_bbcode, c.is_locked, c.created_at,
                    coalesce(array_agg(ci.group_id ORDER BY ci.sort_order, ci.group_id) FILTER (WHERE ci.group_id IS NOT NULL), '{}') AS group_ids
             FROM collages c
             LEFT JOIN collage_items ci ON ci.collage_id = c.id
             WHERE c.deleted_at IS NULL
             GROUP BY c.id
             ORDER BY c.id DESC LIMIT 30",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| CollageRecord {
                id: r.get("id"),
                owner_id: r.get("owner_id"),
                category: r.get("category"),
                name: r.get("name"),
                description_bbcode: r.get("description_bbcode"),
                group_ids: r.get("group_ids"),
                is_locked: r.get("is_locked"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn toggle_bookmark(&self, user_id: i64, object_type: &str, object_id: i64, add: bool) -> Result<(), ObolError> {
        if add {
            sqlx::query("INSERT INTO user_bookmarks (user_id, object_type, object_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                .bind(user_id)
                .bind(object_type)
                .bind(object_id)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        } else {
            sqlx::query("DELETE FROM user_bookmarks WHERE user_id = $1 AND object_type = $2 AND object_id = $3")
                .bind(user_id)
                .bind(object_type)
                .bind(object_id)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        }
        Ok(())
    }

    async fn list_bookmarks(&self, user_id: i64, object_type: &str) -> Result<Vec<i64>, ObolError> {
        sqlx::query_scalar("SELECT object_id FROM user_bookmarks WHERE user_id = $1 AND object_type = $2")
            .bind(user_id)
            .bind(object_type)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)
    }

    async fn create_forum_thread(&self, forum_id: i16, author_id: i64, title: &str, body: &str, _min_read_rank: i16) -> Result<(ForumThreadRecord, ForumPostRecord), ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let tr = sqlx::query(
            "INSERT INTO forum_threads (forum_id, author_id, title, post_count) VALUES ($1, $2, $3, 1)
             RETURNING id, forum_id, author_id, title, is_locked, created_at",
        )
        .bind(forum_id)
        .bind(author_id)
        .bind(title)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let tid: i64 = tr.get("id");
        let pr = sqlx::query(
            "INSERT INTO forum_posts (thread_id, author_id, body_bbcode) VALUES ($1, $2, $3)
             RETURNING id, thread_id, author_id, body_bbcode, created_at",
        )
        .bind(tid)
        .bind(author_id)
        .bind(body)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok((
            ForumThreadRecord {
                id: tid,
                forum_id: tr.get("forum_id"),
                author_id: tr.get("author_id"),
                title: tr.get("title"),
                min_read_rank: 100,
                is_locked: tr.get("is_locked"),
                created_at: tr.get("created_at"),
            },
            ForumPostRecord {
                id: pr.get("id"),
                thread_id: pr.get("thread_id"),
                author_id: pr.get("author_id"),
                body_bbcode: pr.get("body_bbcode"),
                created_at: pr.get("created_at"),
            },
        ))
    }

    async fn find_forum_thread(&self, thread_id: i64) -> Result<Option<(ForumThreadRecord, Vec<ForumPostRecord>)>, ObolError> {
        let tr = sqlx::query(
            "SELECT t.id, t.forum_id, t.author_id, t.title, f.min_read_rank, t.is_locked, t.created_at
             FROM forum_threads t JOIN forums f ON f.id = t.forum_id WHERE t.id = $1",
        )
        .bind(thread_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(trow) = tr else { return Ok(None); };
        let prows = sqlx::query("SELECT id, thread_id, author_id, body_bbcode, created_at FROM forum_posts WHERE thread_id = $1 ORDER BY id ASC")
            .bind(thread_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(Some((
            ForumThreadRecord {
                id: trow.get("id"),
                forum_id: trow.get("forum_id"),
                author_id: trow.get("author_id"),
                title: trow.get("title"),
                min_read_rank: trow.get("min_read_rank"),
                is_locked: trow.get("is_locked"),
                created_at: trow.get("created_at"),
            },
            prows
                .into_iter()
                .map(|r| ForumPostRecord {
                    id: r.get("id"),
                    thread_id: r.get("thread_id"),
                    author_id: r.get("author_id"),
                    body_bbcode: r.get("body_bbcode"),
                    created_at: r.get("created_at"),
                })
                .collect(),
        )))
    }

    async fn create_poll(&self, thread_id: i64, question: &str, answers: Vec<String>) -> Result<ForumPollRecord, ObolError> {
        sqlx::query("INSERT INTO forum_polls (thread_id, question, answers) VALUES ($1, $2, $3)")
            .bind(thread_id)
            .bind(question)
            .bind(serde_json::json!(answers))
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(ForumPollRecord {
            thread_id,
            question: question.into(),
            answers,
            votes: HashMap::new(),
            is_closed: false,
        })
    }

    async fn remove_poll_answer(&self, thread_id: i64, answer_index: usize) -> Result<ForumPollRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("UPDATE forum_polls SET answers = answers - $2 WHERE thread_id = $1")
            .bind(thread_id)
            .bind(answer_index as i32)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM forum_poll_votes WHERE thread_id = $1 AND answer_index = $2")
            .bind(thread_id)
            .bind(answer_index as i32)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.find_poll(thread_id)
            .await?
            .ok_or_else(|| ObolError::NotFound("poll".into()))
    }

    async fn find_poll(&self, thread_id: i64) -> Result<Option<ForumPollRecord>, ObolError> {
        let r = sqlx::query("SELECT thread_id, question, answers, is_closed FROM forum_polls WHERE thread_id = $1")
            .bind(thread_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(r.map(|row| {
            let answers: Vec<String> = serde_json::from_value(row.get("answers")).unwrap_or_default();
            ForumPollRecord {
                thread_id: row.get("thread_id"),
                question: row.get("question"),
                answers,
                votes: HashMap::new(),
                is_closed: row.get("is_closed"),
            }
        }))
    }

    async fn list_forum_threads(&self, max_rank: i16) -> Result<Vec<ForumThreadSummary>, ObolError> {
        let rows = sqlx::query(
            "SELECT t.id, t.forum_id, f.name AS forum_name, u.username AS author_username, t.title,
                    f.min_read_rank, count(fp.id)::int AS post_count, t.created_at
             FROM forum_threads t
             JOIN forums f ON f.id = t.forum_id
             JOIN users u ON u.id = t.author_id
             LEFT JOIN forum_posts fp ON fp.thread_id = t.id
             WHERE f.min_read_rank <= $1
             GROUP BY t.id, f.name, f.min_read_rank, u.username
             ORDER BY t.id DESC LIMIT 50",
        )
        .bind(max_rank)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| ForumThreadSummary {
                id: r.get("id"),
                forum_id: r.get("forum_id"),
                forum_name: r.get("forum_name"),
                author_username: r.get("author_username"),
                title: r.get("title"),
                min_read_rank: r.get("min_read_rank"),
                post_count: r.get("post_count"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn vote_poll(&self, thread_id: i64, user_id: i64, answer_index: usize) -> Result<PortalPollView, ObolError> {
        let poll = self
            .find_poll(thread_id)
            .await?
            .ok_or_else(|| ObolError::NotFound("poll".into()))?;
        if poll.is_closed {
            return Err(ObolError::Validation("poll is closed".into()));
        }
        if answer_index >= poll.answers.len() {
            return Err(ObolError::Validation("invalid poll answer index".into()));
        }
        sqlx::query(
            "INSERT INTO forum_poll_votes (thread_id, user_id, answer_index)
             VALUES ($1, $2, $3)
             ON CONFLICT (thread_id, user_id) DO UPDATE SET answer_index = EXCLUDED.answer_index",
        )
        .bind(thread_id)
        .bind(user_id)
        .bind(answer_index as i32)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        load_pg_poll_view(&self.pool, poll).await
    }

    async fn portal_summary(&self) -> Result<PortalSummary, ObolError> {
        let users_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE enabled = true")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let groups_count: i64 = sqlx::query_scalar("SELECT count(*) FROM torrent_groups WHERE deleted_at IS NULL")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let torrents_count: i64 = sqlx::query_scalar("SELECT count(*) FROM torrents WHERE deleted_at IS NULL")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let requests_count: i64 = sqlx::query_scalar("SELECT count(*) FROM requests WHERE deleted_at IS NULL")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let requests_filled_count: i64 = sqlx::query_scalar("SELECT count(*) FROM requests WHERE deleted_at IS NULL AND filled_torrent_id IS NOT NULL")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let collages_count: i64 = sqlx::query_scalar("SELECT count(*) FROM collages WHERE deleted_at IS NULL")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let threads_count: i64 = sqlx::query_scalar("SELECT count(*) FROM forum_threads")
            .fetch_one(&self.pool).await.map_err(db_err)?;
        let total_snatches: i64 = sqlx::query_scalar("SELECT coalesce(sum(snatched), 0)::bigint FROM torrents WHERE deleted_at IS NULL")
            .fetch_one(&self.pool).await.map_err(db_err)?;

        let rel_rows = sqlx::query(
            "SELECT t.id AS torrent_id, t.group_id, g.name, g.category, g.release_year, g.record_label,
                    t.media, t.format, t.encoding, t.size_bytes, t.log_score, t.seeders, t.leechers,
                    t.snatched, t.freeleech_type, u.username AS uploader_username, t.created_at,
                    coalesce(array_agg(tg.name::text) FILTER (WHERE tg.name IS NOT NULL), '{}') AS tags
             FROM torrents t
             JOIN torrent_groups g ON g.id = t.group_id
             JOIN users u ON u.id = t.uploader_id
             LEFT JOIN tgroup_tags tt ON tt.group_id = g.id
             LEFT JOIN tags tg ON tg.id = tt.tag_id
             WHERE t.deleted_at IS NULL AND g.deleted_at IS NULL
             GROUP BY t.id, g.id, u.username
             ORDER BY t.id DESC LIMIT 10",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let recent_releases = rel_rows
            .into_iter()
            .map(|r| {
                let fl = match r.get::<String, _>("freeleech_type").as_str() {
                    "freeleech" => FreeleechMode::Freeleech,
                    "neutral" => FreeleechMode::Neutral,
                    _ => FreeleechMode::None,
                };
                PortalReleaseItem {
                    group_id: r.get("group_id"),
                    torrent_id: r.get("torrent_id"),
                    name: r.get("name"),
                    category: r.get("category"),
                    release_year: r.get("release_year"),
                    record_label: r.get("record_label"),
                    tags: r.get("tags"),
                    media: r.get("media"),
                    format: r.get("format"),
                    encoding: r.get("encoding"),
                    size_bytes: r.get("size_bytes"),
                    log_score: r.get("log_score"),
                    seeders: r.get("seeders"),
                    leechers: r.get("leechers"),
                    snatched: r.get("snatched"),
                    freeleech_type: fl,
                    uploader_username: r.get("uploader_username"),
                    created_at: r.get("created_at"),
                }
            })
            .collect();

        let recent_threads: Vec<_> = self.list_forum_threads(100).await?.into_iter().take(6).collect();

        let lb_rows = sqlx::query(
            "SELECT u.username, count(t.id)::bigint AS uploads
             FROM torrents t JOIN users u ON u.id = t.uploader_id
             WHERE t.deleted_at IS NULL
             GROUP BY u.username
             ORDER BY uploads DESC, u.username ASC LIMIT 5",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let top_uploaders = lb_rows
            .into_iter()
            .map(|r| PortalLeaderboardEntry {
                username: r.get("username"),
                uploads: r.get("uploads"),
            })
            .collect();

        let poll_row = sqlx::query(
            "SELECT thread_id, question, answers, is_closed FROM forum_polls ORDER BY is_featured DESC, thread_id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let featured_poll = match poll_row {
            Some(row) => {
                let answers: Vec<String> = serde_json::from_value(row.get("answers")).unwrap_or_default();
                let rec = ForumPollRecord {
                    thread_id: row.get("thread_id"),
                    question: row.get("question"),
                    answers,
                    votes: HashMap::new(),
                    is_closed: row.get("is_closed"),
                };
                Some(load_pg_poll_view(&self.pool, rec).await?)
            }
            None => None,
        };

        Ok(PortalSummary {
            users_count,
            groups_count,
            torrents_count,
            requests_count,
            requests_filled_count,
            collages_count,
            threads_count,
            total_snatches,
            recent_releases,
            recent_threads,
            top_uploaders,
            featured_poll,
        })
    }

    async fn send_pm(&self, sender_id: i64, recipient_id: i64, subject: &str, body_enc: Vec<u8>) -> Result<(i64, PmMessageView), ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let cid: i64 = sqlx::query_scalar("INSERT INTO pm_conversations (subject) VALUES ($1) RETURNING id")
            .bind(subject)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("INSERT INTO pm_participants (conversation_id, user_id, is_unread) VALUES ($1, $2, false), ($1, $3, true)")
            .bind(cid)
            .bind(sender_id)
            .bind(recipient_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let r = sqlx::query(
            "INSERT INTO pm_messages (conversation_id, sender_id, body_enc) VALUES ($1, $2, $3)
             RETURNING id, conversation_id, sender_id, body_enc, created_at",
        )
        .bind(cid)
        .bind(sender_id)
        .bind(body_enc)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok((
            cid,
            PmMessageView {
                id: r.get("id"),
                conversation_id: r.get("conversation_id"),
                sender_id: r.get("sender_id"),
                body_enc: r.get("body_enc"),
                created_at: r.get("created_at"),
            },
        ))
    }

    async fn list_pm_messages(&self, conversation_id: i64, viewer_id: i64) -> Result<Vec<PmMessageView>, ObolError> {
        let allowed: bool = sqlx::query_scalar(
            "SELECT exists(SELECT 1 FROM pm_participants WHERE conversation_id = $1 AND user_id = $2 AND is_deleted = false)",
        )
        .bind(conversation_id)
        .bind(viewer_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        if !allowed {
            return Err(ObolError::Forbidden("not a participant in conversation".into()));
        }
        let rows = sqlx::query("SELECT id, conversation_id, sender_id, body_enc, created_at FROM pm_messages WHERE conversation_id = $1 ORDER BY id ASC")
            .bind(conversation_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| PmMessageView {
                id: r.get("id"),
                conversation_id: r.get("conversation_id"),
                sender_id: r.get("sender_id"),
                body_enc: r.get("body_enc"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn list_bonus_items(&self) -> Result<Vec<BonusItemRecord>, ObolError> {
        let rows = sqlx::query("SELECT id, slug, label, cost_points::float8 AS cost_points, effect_type, effect_value FROM bonus_items WHERE enabled = true ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| BonusItemRecord {
                id: r.get("id"),
                slug: r.get("slug"),
                label: r.get("label"),
                cost_points: r.get("cost_points"),
                effect_type: r.get("effect_type"),
                effect_value: r.get("effect_value"),
            })
            .collect())
    }

    async fn purchase_bonus_item(&self, user_id: i64, slug: &str) -> Result<UserRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let item = sqlx::query("SELECT id, cost_points::float8 AS cost_points, effect_type, effect_value FROM bonus_items WHERE slug = $1 AND enabled = true")
            .bind(slug)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ObolError::NotFound("bonus item".into()))?;
        let item_id: i16 = item.get("id");
        let cost: f64 = item.get("cost_points");
        let effect_type: String = item.get("effect_type");
        let effect_val: i32 = item.get("effect_value");

        let upd = sqlx::query("UPDATE user_stats SET bonus_points = bonus_points - $2::numeric WHERE user_id = $1 AND bonus_points >= $2::numeric")
            .bind(user_id)
            .bind(cost)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if upd.rows_affected() == 0 {
            return Err(ObolError::Validation("insufficient Obol bonus points".into()));
        }
        if effect_type == "add_tokens" {
            sqlx::query("UPDATE user_stats SET fl_tokens = fl_tokens + $2 WHERE user_id = $1")
                .bind(user_id)
                .bind(effect_val)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        } else if effect_type == "add_invite" {
            sqlx::query("UPDATE user_stats SET invites = invites + $2 WHERE user_id = $1")
                .bind(user_id)
                .bind(effect_val)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        sqlx::query("INSERT INTO bonus_purchases (user_id, item_id, cost_points) VALUES ($1, $2, $3::numeric)")
            .bind(user_id)
            .bind(item_id)
            .bind(cost)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.find_user_by_id(user_id)
            .await?
            .ok_or_else(|| ObolError::NotFound("user".into()))
    }

    async fn credit_donation(&self, user_id: i64, chain: &str, txid: &str, amount_native: &str, amount_eur: f64) -> Result<DonationRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let row = sqlx::query(
            "INSERT INTO donations (user_id, chain, txid, amount_native, amount_eur, rank_awarded)
             VALUES ($1, $2, $3, $4::numeric, $5::numeric, 1)
             ON CONFLICT (chain, txid) DO NOTHING
             RETURNING id, user_id, chain, txid, amount_native::text, amount_eur::float8 AS amount_eur, created_at",
        )
        .bind(user_id)
        .bind(chain)
        .bind(txid)
        .bind(amount_native)
        .bind(amount_eur)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ObolError::Conflict(format!("duplicate donation txid {txid}")))?;
        sqlx::query("UPDATE users SET donor_rank = donor_rank + 1 WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(DonationRecord {
            id: row.get("id"),
            user_id: row.get("user_id"),
            chain: row.get("chain"),
            txid: row.get("txid"),
            amount_native: row.get("amount_native"),
            amount_eur: row.get("amount_eur"),
            created_at: row.get("created_at"),
        })
    }

    async fn create_report(&self, reporter_id: i64, torrent_id: i64, report_type: &str, comment: &str) -> Result<ReportRecord, ObolError> {
        let r = sqlx::query(
            "INSERT INTO reports_v2 (reporter_id, torrent_id, report_type, user_comment)
             VALUES ($1, $2, $3, $4)
             RETURNING id, reporter_id, torrent_id, report_type, user_comment, resolver_id, staff_comment, status, created_at",
        )
        .bind(reporter_id)
        .bind(torrent_id)
        .bind(report_type)
        .bind(comment)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(ReportRecord {
            id: r.get("id"),
            reporter_id: r.get("reporter_id"),
            torrent_id: r.get("torrent_id"),
            report_type: r.get("report_type"),
            user_comment: r.get("user_comment"),
            resolver_id: r.get("resolver_id"),
            staff_comment: r.get("staff_comment"),
            status: r.get("status"),
            created_at: r.get("created_at"),
        })
    }

    async fn moderate_user(&self, target_id: i64, new_class_id: Option<i16>, enabled: Option<bool>, title_bbcode: Option<String>, note: &str, actor_id: i64) -> Result<UserRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "UPDATE users SET
                primary_class_id = coalesce($2, primary_class_id),
                enabled = coalesce($3, enabled),
                title_bbcode = coalesce($4, title_bbcode)
             WHERE id = $1",
        )
        .bind(target_id)
        .bind(new_class_id)
        .bind(enabled)
        .bind(title_bbcode)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if !note.trim().is_empty() {
            sqlx::query("INSERT INTO audit_trail (user_id, actor_id, event_type, note) VALUES ($1, $2, 'moderation', $3)")
                .bind(target_id)
                .bind(actor_id)
                .bind(note)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        self.find_user_by_id(target_id)
            .await?
            .ok_or_else(|| ObolError::NotFound("user".into()))
    }

    async fn create_expunge_request(&self, user_id: i64, target_type: &str, reason: &str) -> Result<ExpungeRequestRecord, ObolError> {
        let r = sqlx::query(
            "INSERT INTO expunge_requests (user_id, target_type, reason) VALUES ($1, $2, $3)
             RETURNING id, user_id, target_type, reason, status, handled_by, created_at, handled_at",
        )
        .bind(user_id)
        .bind(target_type)
        .bind(reason)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(ExpungeRequestRecord {
            id: r.get("id"),
            user_id: r.get("user_id"),
            target_type: r.get("target_type"),
            reason: r.get("reason"),
            status: r.get("status"),
            handled_by: r.get("handled_by"),
            created_at: r.get("created_at"),
            handled_at: r.get("handled_at"),
        })
    }

    async fn resolve_expunge_request(&self, req_id: i64, approve: bool, actor_id: i64) -> Result<ExpungeRequestRecord, ObolError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let status = if approve { "approved" } else { "denied" };
        let r = sqlx::query(
            "UPDATE expunge_requests SET status = $2, handled_by = $3, handled_at = now() WHERE id = $1
             RETURNING id, user_id, target_type, reason, status, handled_by, created_at, handled_at",
        )
        .bind(req_id)
        .bind(status)
        .bind(actor_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ObolError::NotFound("expunge request".into()))?;
        let uid: i64 = r.get("user_id");
        let target_type: String = r.get("target_type");
        if approve && (target_type == "ip" || target_type == "all_pii") {
            sqlx::query("DELETE FROM ip_history WHERE user_id = $1")
                .bind(uid)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(ExpungeRequestRecord {
            id: r.get("id"),
            user_id: uid,
            target_type,
            reason: r.get("reason"),
            status: r.get("status"),
            handled_by: r.get("handled_by"),
            created_at: r.get("created_at"),
            handled_at: r.get("handled_at"),
        })
    }

    async fn list_audit_trail(&self, user_id: i64) -> Result<Vec<AuditEntryRecord>, ObolError> {
        let rows = sqlx::query("SELECT id, user_id, actor_id, event_type, note, created_at FROM audit_trail WHERE user_id = $1 ORDER BY id DESC LIMIT 100")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| AuditEntryRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                actor_id: r.get("actor_id"),
                event_type: r.get("event_type"),
                note: r.get("note"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn load_tracker_bootstrap(&self) -> Result<(Vec<(Vec<u8>, PasskeyAccount)>, Vec<([u8; 20], TorrentSwarmMeta)>), ObolError> {
        let urows = sqlx::query(
            "SELECT u.id, u.passkey_hmac, u.enabled, s.can_leech
             FROM users u JOIN user_stats s ON s.user_id = u.id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let passkeys = urows
            .into_iter()
            .map(|r| {
                (
                    r.get::<Vec<u8>, _>("passkey_hmac"),
                    PasskeyAccount {
                        user_id: r.get("id"),
                        enabled: r.get("enabled"),
                        can_leech: r.get("can_leech"),
                    },
                )
            })
            .collect();

        let trows = sqlx::query(
            "SELECT id, infohash, freeleech_type FROM torrents WHERE deleted_at IS NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let torrents = trows
            .into_iter()
            .filter_map(|r| {
                let ih_vec: Vec<u8> = r.get("infohash");
                let ih: [u8; 20] = ih_vec.as_slice().try_into().ok()?;
                let fl = match r.get::<String, _>("freeleech_type").as_str() {
                    "freeleech" => FreeleechMode::Freeleech,
                    "neutral" => FreeleechMode::Neutral,
                    _ => FreeleechMode::None,
                };
                Some((
                    ih,
                    TorrentSwarmMeta {
                        torrent_id: r.get("id"),
                        freeleech: fl,
                    },
                ))
            })
            .collect();
        Ok((passkeys, torrents))
    }

    async fn apply_tracker_deltas(&self, deltas: &[TrackerDelta]) -> Result<(), ObolError> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        for d in deltas {
            sqlx::query("UPDATE user_stats SET uploaded_bytes = uploaded_bytes + $2, downloaded_bytes = downloaded_bytes + $3, updated_at = now() WHERE user_id = $1")
                .bind(d.user_id)
                .bind(d.uploaded_delta as i64)
                .bind(d.downloaded_delta as i64)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            if d.snatched {
                sqlx::query("UPDATE torrents SET snatched = snatched + 1 WHERE id = $1")
                    .bind(d.torrent_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn purge_expired_pii(&self, now: DateTime<Utc>) -> Result<PurgeSummary, ObolError> {
        let ip_res = sqlx::query("DELETE FROM ip_history WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        let sess_res = sqlx::query("DELETE FROM user_sessions WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        let err_res = sqlx::query("DELETE FROM error_logs WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(PurgeSummary {
            ip_history_deleted: ip_res.rows_affected(),
            sessions_deleted: sess_res.rows_affected(),
            error_logs_deleted: err_res.rows_affected(),
        })
    }

    async fn record_redacted_error(&self, method: &str, path: &str, status: i16, message: &str, meta: serde_json::Value) -> Result<(), ObolError> {
        let digest = sha256_bytes(format!("{method}:{path}:{status}:{message}").as_bytes());
        sqlx::query(
            "INSERT INTO error_logs (digest, method, route_path, status_code, message, redacted_meta)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (digest) DO UPDATE SET occurrence_count = error_logs.occurrence_count + 1,
                last_seen_at = now(), redacted_meta = EXCLUDED.redacted_meta",
        )
        .bind(digest)
        .bind(method)
        .bind(path)
        .bind(status)
        .bind(message)
        .bind(meta)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}

fn row_to_user(r: sqlx::postgres::PgRow) -> UserRecord {
    let paranoia: Vec<String> = serde_json::from_value(r.get("paranoia")).unwrap_or_default();
    let recovery_hashes: Vec<String> = serde_json::from_value(r.get("recovery_hashes")).unwrap_or_default();
    UserRecord {
        id: r.get("id"),
        username: r.get("username"),
        email_enc: r.get("email_enc"),
        email_hmac: r.get("email_hmac"),
        password_hash: r.get("password_hash"),
        passkey_enc: r.get("passkey_enc"),
        passkey_hmac: r.get("passkey_hmac"),
        primary_class_id: r.get("primary_class_id"),
        custom_capabilities: r.get("custom_capabilities"),
        enabled: r.get("enabled"),
        locked_reason: r.get("locked_reason"),
        enforce_mfa: r.get("enforce_mfa"),
        disable_ip_history: r.get("disable_ip_history"),
        title_bbcode: r.get("title_bbcode"),
        paranoia,
        donor_rank: r.get("donor_rank"),
        donor_icon_link: r.get("donor_icon_link"),
        donor_hover_text: r.get("donor_hover_text"),
        uploaded_bytes: r.get("uploaded_bytes"),
        downloaded_bytes: r.get("downloaded_bytes"),
        bonus_points: r.get("bonus_points"),
        fl_tokens: r.get("fl_tokens"),
        invites: r.get("invites"),
        can_leech: r.get("can_leech"),
        totp_secret_enc: r.get("totp_secret_enc"),
        recovery_hashes,
        created_at: r.get("created_at"),
    }
}

fn row_to_torrent(r: sqlx::postgres::PgRow) -> TorrentRecord {
    let file_list: Vec<TorrentFileEntry> = serde_json::from_value(r.get("file_list")).unwrap_or_default();
    let fl = match r.get::<String, _>("freeleech_type").as_str() {
        "freeleech" => FreeleechMode::Freeleech,
        "neutral" => FreeleechMode::Neutral,
        _ => FreeleechMode::None,
    };
    TorrentRecord {
        id: r.get("id"),
        group_id: r.get("group_id"),
        uploader_id: r.get("uploader_id"),
        infohash: r.get("infohash"),
        info_bytes: r.get("info_bytes"),
        media: r.get("media"),
        format: r.get("format"),
        encoding: r.get("encoding"),
        remastered: r.get("remastered"),
        remaster_year: r.get("remaster_year"),
        remaster_title: r.get("remaster_title"),
        size_bytes: r.get("size_bytes"),
        file_list,
        has_log: r.get("has_log"),
        log_score: r.get("log_score"),
        log_checksum_ok: r.get("log_checksum_ok"),
        freeleech_type: fl,
        seeders: r.get("seeders"),
        leechers: r.get("leechers"),
        snatched: r.get("snatched"),
        created_at: r.get("created_at"),
        deleted_at: r.get("deleted_at"),
    }
}

fn row_to_request(r: sqlx::postgres::PgRow) -> RequestRecord {
    RequestRecord {
        id: r.get("id"),
        creator_id: r.get("creator_id"),
        category: r.get("category"),
        title: r.get("title"),
        release_year: r.get("release_year"),
        description_bbcode: r.get("description_bbcode"),
        bounty_bytes: r.get("bounty_bytes"),
        filled_torrent_id: r.get("filled_torrent_id"),
        filler_id: r.get("filler_id"),
        created_at: r.get("created_at"),
    }
}

async fn load_pg_poll_view(pool: &PgPool, poll: ForumPollRecord) -> Result<PortalPollView, ObolError> {
    let mut counts = vec![0i64; poll.answers.len()];
    let vote_rows = sqlx::query(
        "SELECT answer_index, count(*)::bigint AS cnt FROM forum_poll_votes WHERE thread_id = $1 GROUP BY answer_index",
    )
    .bind(poll.thread_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    for row in vote_rows {
        let idx: i32 = row.get("answer_index");
        if idx >= 0 {
            if let Some(slot) = counts.get_mut(idx as usize) {
                *slot = row.get("cnt");
            }
        }
    }
    Ok(PortalPollView {
        thread_id: poll.thread_id,
        question: poll.question,
        answers: poll.answers,
        counts,
    })
}
