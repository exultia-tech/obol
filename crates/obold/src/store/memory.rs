use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

#[derive(Default)]
struct MemoryData {
    next_id: i64,
    classes: HashMap<i16, UserClass>,
    users: HashMap<i64, UserRecord>,
    sessions: HashMap<Uuid, SessionRecord>,
    api_tokens: HashMap<i64, ApiTokenRecord>,
    ip_bans: Vec<ipnet::IpNet>,
    login_watch: HashMap<Vec<u8>, LoginWatchState>,
    known_asns: HashMap<i64, HashSet<i64>>,
    ip_history: Vec<IpHistoryRecord>,
    expunge_requests: HashMap<i64, ExpungeRequestRecord>,
    tgroups: HashMap<i64, TorrentGroupRecord>,
    torrents: HashMap<i64, TorrentRecord>,
    fl_tokens: HashMap<(i64, i64), DateTime<Utc>>,
    requests: HashMap<i64, RequestRecord>,
    request_votes: Vec<(i64, i64, i64)>, // (request_id, user_id, bounty_bytes)
    collages: HashMap<i64, CollageRecord>,
    bookmarks: HashSet<(i64, String, i64)>,
    threads: HashMap<i64, ForumThreadRecord>,
    posts: Vec<ForumPostRecord>,
    polls: HashMap<i64, ForumPollRecord>,
    pm_convos: HashMap<i64, (String, Vec<i64>, Vec<PmMessageView>)>,
    bonus_items: Vec<BonusItemRecord>,
    donations: Vec<DonationRecord>,
    reports: HashMap<i64, ReportRecord>,
    audit_trail: Vec<AuditEntryRecord>,
    errors: Vec<(i16, String, String, serde_json::Value)>,
}

pub struct InMemoryStore {
    data: RwLock<MemoryData>,
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStore {
    pub fn new() -> Self {
        let mut d = MemoryData {
            next_id: 1,
            ..Default::default()
        };
        let classes = [
            UserClass {
                id: 1,
                slug: "user".into(),
                name: "User".into(),
                rank_level: 100,
                is_staff: false,
                capabilities: vec![
                    "torrents:read".into(),
                    "torrents:download".into(),
                    "requests:read".into(),
                    "forums:read".into(),
                    "forums:post".into(),
                    "pm:send".into(),
                    "expunge:request".into(),
                ],
            },
            UserClass {
                id: 2,
                slug: "member".into(),
                name: "Member".into(),
                rank_level: 150,
                is_staff: false,
                capabilities: vec![
                    "torrents:read".into(),
                    "torrents:download".into(),
                    "torrents:upload".into(),
                    "torrents:zip".into(),
                    "requests:read".into(),
                    "requests:create".into(),
                    "requests:vote".into(),
                    "collages:create".into(),
                    "forums:read".into(),
                    "forums:post".into(),
                    "pm:send".into(),
                    "expunge:request".into(),
                ],
            },
            UserClass {
                id: 5,
                slug: "mod".into(),
                name: "Moderator".into(),
                rank_level: 800,
                is_staff: true,
                capabilities: vec![
                    "torrents:read".into(),
                    "torrents:download".into(),
                    "torrents:upload".into(),
                    "torrents:edit".into(),
                    "torrents:delete".into(),
                    "torrents:zip".into(),
                    "requests:manage".into(),
                    "collages:manage".into(),
                    "forums:moderate".into(),
                    "reports:handle".into(),
                    "users:mod".into(),
                    "users:warn".into(),
                    "site:disable_ip_history".into(),
                ],
            },
            UserClass {
                id: 6,
                slug: "sysop".into(),
                name: "Sysop".into(),
                rank_level: 1000,
                is_staff: true,
                capabilities: vec!["*".into()],
            },
        ];
        for c in classes {
            d.classes.insert(c.id, c);
        }
        d.bonus_items = vec![
            BonusItemRecord {
                id: 1,
                slug: "token-1".into(),
                label: "1 Sponsored Bandwidth Grant".into(),
                cost_points: 100.0,
                effect_type: "add_tokens".into(),
                effect_value: 1,
            },
            BonusItemRecord {
                id: 2,
                slug: "invite-1".into(),
                label: "1 User Invite".into(),
                cost_points: 5000.0,
                effect_type: "add_invite".into(),
                effect_value: 1,
            },
        ];
        Self {
            data: RwLock::new(d),
        }
    }

    pub fn add_ip_ban(&self, net: ipnet::IpNet) {
        self.data.write().unwrap().ip_bans.push(net);
    }

    pub fn error_count(&self) -> usize {
        self.data.read().unwrap().errors.len()
    }

    pub fn last_error_meta(&self) -> Option<serde_json::Value> {
        self.data.read().unwrap().errors.last().map(|e| e.3.clone())
    }
}

fn alloc_id(d: &mut MemoryData) -> i64 {
    let id = d.next_id;
    d.next_id += 1;
    id
}

#[async_trait]
impl ObolStore for InMemoryStore {
    async fn class_by_id(&self, id: i16) -> Result<UserClass, ObolError> {
        self.data
            .read()
            .unwrap()
            .classes
            .get(&id)
            .cloned()
            .ok_or_else(|| ObolError::NotFound(format!("class {id}")))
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
        let mut d = self.data.write().unwrap();
        if d.users.values().any(|u| u.username.eq_ignore_ascii_case(username)) {
            return Err(ObolError::Conflict("username already exists".into()));
        }
        if d.users.values().any(|u| u.email_hmac == email_hmac) {
            return Err(ObolError::Conflict("email already registered".into()));
        }
        let is_first = d.users.is_empty();
        let id = alloc_id(&mut d);
        let rec = UserRecord {
            id,
            username: username.to_string(),
            email_enc,
            email_hmac,
            password_hash,
            passkey_enc,
            passkey_hmac,
            primary_class_id: if is_first { 6 } else { 2 }, // First account = Sysop; default test/member = Member
            custom_capabilities: vec![],
            enabled: true,
            locked_reason: None,
            enforce_mfa: false,
            disable_ip_history: false,
            title_bbcode: String::new(),
            paranoia: vec![],
            donor_rank: 0,
            donor_icon_link: String::new(),
            donor_hover_text: String::new(),
            uploaded_bytes: 10 * 1024 * 1024 * 1024, // 10 GiB seed buffer for new users
            downloaded_bytes: 0,
            bonus_points: 500.0,
            fl_tokens: 2,
            invites: 0,
            can_leech: true,
            totp_secret_enc: None,
            recovery_hashes: vec![],
            created_at: Utc::now(),
        };
        d.users.insert(id, rec.clone());
        Ok(rec)
    }

    async fn find_user_by_id(&self, id: i64) -> Result<Option<UserRecord>, ObolError> {
        Ok(self.data.read().unwrap().users.get(&id).cloned())
    }

    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .users
            .values()
            .find(|u| u.username.eq_ignore_ascii_case(username))
            .cloned())
    }

    async fn find_user_by_email_hmac(&self, email_hmac: &[u8]) -> Result<Option<UserRecord>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .users
            .values()
            .find(|u| u.email_hmac.as_slice() == email_hmac)
            .cloned())
    }

    async fn set_totp(&self, user_id: i64, totp_enc: Vec<u8>, recovery_hashes: Vec<String>) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        let u = d.users.get_mut(&user_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
        u.totp_secret_enc = Some(totp_enc);
        u.recovery_hashes = recovery_hashes;
        Ok(())
    }

    async fn consume_recovery_hash(&self, user_id: i64, index: usize) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        let u = d.users.get_mut(&user_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
        if index < u.recovery_hashes.len() {
            u.recovery_hashes.remove(index);
        }
        Ok(())
    }

    async fn is_ip_banned(&self, ip_str: &str) -> Result<bool, ObolError> {
        let ip: std::net::IpAddr = ip_str
            .parse()
            .map_err(|_| ObolError::Validation("invalid IP".into()))?;
        Ok(self.data.read().unwrap().ip_bans.iter().any(|n| n.contains(&ip)))
    }

    async fn get_login_watch(&self, ip_hmac: &[u8]) -> Result<LoginWatchState, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .login_watch
            .get(ip_hmac)
            .cloned()
            .unwrap_or_default())
    }

    async fn save_login_watch(&self, ip_hmac: &[u8], _user_id: Option<i64>, state: &LoginWatchState) -> Result<(), ObolError> {
        self.data.write().unwrap().login_watch.insert(ip_hmac.to_vec(), state.clone());
        Ok(())
    }

    async fn is_asn_known(&self, user_id: i64, _ip_str: &str) -> Result<(bool, Option<i64>), ObolError> {
        let d = self.data.read().unwrap();
        let set = d.known_asns.get(&user_id);
        let asn = 64512i64;
        // First login (empty set) trusts initial ASN or requires explicit challenge if populated
        let known = match set {
            None => true,
            Some(s) => s.contains(&asn),
        };
        Ok((known, Some(asn)))
    }

    async fn trust_asn(&self, user_id: i64, asn: i64) -> Result<(), ObolError> {
        self.data.write().unwrap().known_asns.entry(user_id).or_default().insert(asn);
        Ok(())
    }

    async fn record_ip_history(&self, user_id: i64, ip_enc: Vec<u8>, ip_hmac: Vec<u8>) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        let id = alloc_id(&mut d);
        let now = Utc::now();
        d.ip_history.push(IpHistoryRecord {
            id,
            user_id,
            ip_enc,
            ip_hmac,
            seen_at: now,
            expires_at: now + chrono::Duration::days(90),
        });
        Ok(())
    }

    async fn list_ip_history(&self, user_id: i64) -> Result<Vec<IpHistoryRecord>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .ip_history
            .iter()
            .filter(|r| r.user_id == user_id)
            .cloned()
            .collect())
    }

    async fn create_session(&self, sess: SessionRecord) -> Result<(), ObolError> {
        self.data.write().unwrap().sessions.insert(sess.id, sess);
        Ok(())
    }

    async fn find_session_by_token_hash(&self, token_hash: &[u8]) -> Result<Option<SessionRecord>, ObolError> {
        let now = Utc::now();
        Ok(self
            .data
            .read()
            .unwrap()
            .sessions
            .values()
            .find(|s| s.token_hash.as_slice() == token_hash && s.revoked_at.is_none() && s.expires_at > now)
            .cloned())
    }

    async fn revoke_session(&self, id: Uuid) -> Result<(), ObolError> {
        if let Some(s) = self.data.write().unwrap().sessions.get_mut(&id) {
            s.revoked_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn create_api_token(&self, user_id: i64, name: &str, token_hash: Vec<u8>, prefix: &str, scopes: Vec<String>) -> Result<ApiTokenRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let id = alloc_id(&mut d);
        let rec = ApiTokenRecord {
            id,
            user_id,
            name: name.to_string(),
            token_hash,
            token_prefix: prefix.to_string(),
            scopes,
            created_at: Utc::now(),
            revoked_at: None,
        };
        d.api_tokens.insert(id, rec.clone());
        Ok(rec)
    }

    async fn find_api_token_by_hash(&self, token_hash: &[u8]) -> Result<Option<ApiTokenRecord>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .api_tokens
            .values()
            .find(|t| t.token_hash.as_slice() == token_hash && t.revoked_at.is_none())
            .cloned())
    }

    async fn list_api_tokens(&self, user_id: i64) -> Result<Vec<ApiTokenRecord>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .api_tokens
            .values()
            .filter(|t| t.user_id == user_id && t.revoked_at.is_none())
            .cloned()
            .collect())
    }

    async fn revoke_api_token(&self, user_id: i64, token_id: i64) -> Result<bool, ObolError> {
        let mut d = self.data.write().unwrap();
        if let Some(t) = d.api_tokens.get_mut(&token_id) {
            if t.user_id == user_id && t.revoked_at.is_none() {
                t.revoked_at = Some(Utc::now());
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn create_torrent(&self, input: CreateTorrentInput) -> Result<(TorrentGroupRecord, TorrentRecord), ObolError> {
        let mut d = self.data.write().unwrap();
        if d.torrents.values().any(|t| t.infohash == input.infohash && t.deleted_at.is_none()) {
            return Err(ObolError::Conflict("infohash already registered".into()));
        }
        let group = match input.group_id {
            Some(gid) => d
                .tgroups
                .get(&gid)
                .cloned()
                .ok_or_else(|| ObolError::NotFound(format!("group {gid}")))?,
            None => {
                let gid = alloc_id(&mut d);
                let g = TorrentGroupRecord {
                    id: gid,
                    category: input.category,
                    release_type: input.release_type,
                    name: input.group_name,
                    release_year: input.release_year,
                    record_label: input.record_label,
                    catalogue_number: input.catalogue_number,
                    wiki_body_bbcode: String::new(),
                    wiki_image_url: String::new(),
                    tags: input.tags,
                    created_at: Utc::now(),
                };
                d.tgroups.insert(gid, g.clone());
                g
            }
        };
        let tid = alloc_id(&mut d);
        let tor = TorrentRecord {
            id: tid,
            group_id: group.id,
            uploader_id: input.uploader_id,
            infohash: input.infohash.to_vec(),
            info_bytes: input.info_bytes,
            media: input.media,
            format: input.format,
            encoding: input.encoding,
            remastered: input.remastered,
            remaster_year: input.remaster_year,
            remaster_title: input.remaster_title,
            size_bytes: input.size_bytes,
            file_list: input.file_list,
            has_log: input.has_log,
            log_score: input.log_score,
            log_checksum_ok: input.log_checksum_ok,
            freeleech_type: FreeleechMode::None,
            seeders: 0,
            leechers: 0,
            snatched: 0,
            created_at: Utc::now(),
            deleted_at: None,
        };
        d.torrents.insert(tid, tor.clone());
        Ok((group, tor))
    }

    async fn search_torrents(&self, query: &str, category: Option<&str>, tag: Option<&str>) -> Result<Vec<(TorrentGroupRecord, Vec<TorrentRecord>)>, ObolError> {
        let d = self.data.read().unwrap();
        let q = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for g in d.tgroups.values() {
            if let Some(cat) = category.filter(|c| !c.is_empty()) {
                if !g.category.eq_ignore_ascii_case(cat) {
                    continue;
                }
            }
            if let Some(tg) = tag.filter(|t| !t.is_empty()) {
                if !g.tags.iter().any(|x| x.eq_ignore_ascii_case(tg)) {
                    continue;
                }
            }
            if !q.is_empty()
                && !g.name.to_ascii_lowercase().contains(&q)
                && !g.record_label.to_ascii_lowercase().contains(&q)
                && !g.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            {
                continue;
            }
            let tors: Vec<_> = d
                .torrents
                .values()
                .filter(|t| t.group_id == g.id && t.deleted_at.is_none())
                .cloned()
                .collect();
            out.push((g.clone(), tors));
        }
        Ok(out)
    }

    async fn find_group(&self, group_id: i64) -> Result<Option<(TorrentGroupRecord, Vec<TorrentRecord>)>, ObolError> {
        let d = self.data.read().unwrap();
        let Some(g) = d.tgroups.get(&group_id).cloned() else {
            return Ok(None);
        };
        let tors = d
            .torrents
            .values()
            .filter(|t| t.group_id == group_id && t.deleted_at.is_none())
            .cloned()
            .collect();
        Ok(Some((g, tors)))
    }

    async fn find_torrent(&self, torrent_id: i64) -> Result<Option<TorrentRecord>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .torrents
            .get(&torrent_id)
            .filter(|t| t.deleted_at.is_none())
            .cloned())
    }

    async fn activate_fl_token(&self, user_id: i64, torrent_id: i64, expires_at: DateTime<Utc>) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        if !d.torrents.contains_key(&torrent_id) {
            return Err(ObolError::NotFound("torrent".into()));
        }
        if !d.fl_tokens.contains_key(&(user_id, torrent_id)) {
            let u = d.users.get_mut(&user_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
            if u.fl_tokens <= 0 {
                return Err(ObolError::Validation("no freeleech tokens remaining".into()));
            }
            u.fl_tokens -= 1;
        }
        d.fl_tokens.insert((user_id, torrent_id), expires_at);
        Ok(())
    }

    async fn has_active_fl_token(&self, user_id: i64, torrent_id: i64, now: DateTime<Utc>) -> Result<bool, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .fl_tokens
            .get(&(user_id, torrent_id))
            .map(|exp| *exp > now)
            .unwrap_or(false))
    }

    async fn rename_tag(&self, old_name: &str, new_name: &str) -> Result<u64, ObolError> {
        let mut d = self.data.write().unwrap();
        let mut changed = 0u64;
        for g in d.tgroups.values_mut() {
            if let Some(pos) = g.tags.iter().position(|t| t.eq_ignore_ascii_case(old_name)) {
                g.tags[pos] = new_name.to_string();
                changed += 1;
            }
        }
        Ok(changed)
    }

    async fn create_request(&self, creator_id: i64, category: &str, title: &str, year: Option<i16>, desc: &str, bounty_bytes: i64) -> Result<RequestRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let u = d.users.get_mut(&creator_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
        if bounty_bytes <= 0 || u.uploaded_bytes < bounty_bytes {
            return Err(ObolError::Validation("insufficient upload buffer for bounty".into()));
        }
        u.uploaded_bytes -= bounty_bytes;
        let id = alloc_id(&mut d);
        let req = RequestRecord {
            id,
            creator_id,
            category: category.to_string(),
            title: title.to_string(),
            release_year: year,
            description_bbcode: desc.to_string(),
            bounty_bytes,
            filled_torrent_id: None,
            filler_id: None,
            created_at: Utc::now(),
        };
        d.requests.insert(id, req.clone());
        d.request_votes.push((id, creator_id, bounty_bytes));
        Ok(req)
    }

    async fn vote_request(&self, request_id: i64, user_id: i64, bounty_bytes: i64) -> Result<RequestRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        {
            let u = d.users.get_mut(&user_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
            if bounty_bytes <= 0 || u.uploaded_bytes < bounty_bytes {
                return Err(ObolError::Validation("insufficient upload buffer for bounty".into()));
            }
            u.uploaded_bytes -= bounty_bytes;
        }
        let req = d.requests.get_mut(&request_id).ok_or_else(|| ObolError::NotFound("request".into()))?;
        req.bounty_bytes += bounty_bytes;
        let updated = req.clone();
        d.request_votes.push((request_id, user_id, bounty_bytes));
        Ok(updated)
    }

    async fn remove_request_bounty(&self, request_id: i64, user_id: i64, actor_id: i64) -> Result<i64, ObolError> {
        let mut d = self.data.write().unwrap();
        if !d.requests.contains_key(&request_id) {
            return Err(ObolError::NotFound("request".into()));
        }
        let mut removed_bytes = 0i64;
        d.request_votes.retain(|&(rid, uid, bytes)| {
            if rid == request_id && uid == user_id {
                removed_bytes += bytes;
                false
            } else {
                true
            }
        });
        if removed_bytes > 0 {
            if let Some(req) = d.requests.get_mut(&request_id) {
                req.bounty_bytes = (req.bounty_bytes - removed_bytes).max(0);
            }
            let aid = alloc_id(&mut d);
            d.audit_trail.push(AuditEntryRecord {
                id: aid,
                user_id,
                actor_id: Some(actor_id),
                event_type: "request_bounty_removed".into(),
                note: format!("Removed {removed_bytes}b bounty on request #{request_id}"),
                created_at: Utc::now(),
            });
        }
        Ok(removed_bytes)
    }

    async fn find_request(&self, request_id: i64) -> Result<Option<RequestRecord>, ObolError> {
        Ok(self.data.read().unwrap().requests.get(&request_id).cloned())
    }

    async fn list_requests(&self, query: &str) -> Result<Vec<RequestRecord>, ObolError> {
        let q = query.trim().to_ascii_lowercase();
        let mut out: Vec<_> = self
            .data
            .read()
            .unwrap()
            .requests
            .values()
            .filter(|r| q.is_empty() || r.title.to_ascii_lowercase().contains(&q))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.bounty_bytes.cmp(&a.bounty_bytes).then(b.id.cmp(&a.id)));
        Ok(out)
    }

    async fn create_collage(&self, owner_id: i64, category: &str, name: &str, desc: &str) -> Result<CollageRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let id = alloc_id(&mut d);
        let c = CollageRecord {
            id,
            owner_id,
            category: category.into(),
            name: name.into(),
            description_bbcode: desc.into(),
            group_ids: vec![],
            is_locked: false,
            created_at: Utc::now(),
        };
        d.collages.insert(id, c.clone());
        Ok(c)
    }

    async fn add_collage_group(&self, collage_id: i64, group_id: i64, _user_id: i64) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        if !d.tgroups.contains_key(&group_id) {
            return Err(ObolError::NotFound("torrent group".into()));
        }
        let c = d.collages.get_mut(&collage_id).ok_or_else(|| ObolError::NotFound("collage".into()))?;
        if !c.group_ids.contains(&group_id) {
            c.group_ids.push(group_id);
        }
        Ok(())
    }

    async fn list_collages(&self) -> Result<Vec<CollageRecord>, ObolError> {
        let mut out: Vec<_> = self.data.read().unwrap().collages.values().cloned().collect();
        out.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(out)
    }

    async fn toggle_bookmark(&self, user_id: i64, object_type: &str, object_id: i64, add: bool) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        let key = (user_id, object_type.to_string(), object_id);
        if add {
            d.bookmarks.insert(key);
        } else {
            d.bookmarks.remove(&key);
        }
        Ok(())
    }

    async fn list_bookmarks(&self, user_id: i64, object_type: &str) -> Result<Vec<i64>, ObolError> {
        Ok(self
            .data
            .read()
            .unwrap()
            .bookmarks
            .iter()
            .filter(|(uid, ot, _)| *uid == user_id && ot == object_type)
            .map(|(_, _, oid)| *oid)
            .collect())
    }

    async fn create_forum_thread(&self, forum_id: i16, author_id: i64, title: &str, body: &str, min_read_rank: i16) -> Result<(ForumThreadRecord, ForumPostRecord), ObolError> {
        let mut d = self.data.write().unwrap();
        let tid = alloc_id(&mut d);
        let pid = alloc_id(&mut d);
        let now = Utc::now();
        let t = ForumThreadRecord {
            id: tid,
            forum_id,
            author_id,
            title: title.into(),
            min_read_rank,
            is_locked: false,
            created_at: now,
        };
        let p = ForumPostRecord {
            id: pid,
            thread_id: tid,
            author_id,
            body_bbcode: body.into(),
            created_at: now,
        };
        d.threads.insert(tid, t.clone());
        d.posts.push(p.clone());
        Ok((t, p))
    }

    async fn find_forum_thread(&self, thread_id: i64) -> Result<Option<(ForumThreadRecord, Vec<ForumPostRecord>)>, ObolError> {
        let d = self.data.read().unwrap();
        let Some(t) = d.threads.get(&thread_id).cloned() else {
            return Ok(None);
        };
        let posts = d.posts.iter().filter(|p| p.thread_id == thread_id).cloned().collect();
        Ok(Some((t, posts)))
    }

    async fn create_poll(&self, thread_id: i64, question: &str, answers: Vec<String>) -> Result<ForumPollRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let p = ForumPollRecord {
            thread_id,
            question: question.into(),
            answers,
            votes: HashMap::new(),
            is_closed: false,
        };
        d.polls.insert(thread_id, p.clone());
        Ok(p)
    }

    async fn remove_poll_answer(&self, thread_id: i64, answer_index: usize) -> Result<ForumPollRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let poll = d.polls.get_mut(&thread_id).ok_or_else(|| ObolError::NotFound("poll".into()))?;
        if answer_index < poll.answers.len() {
            poll.answers.remove(answer_index);
            poll.votes.retain(|_, v| *v != answer_index);
        }
        Ok(poll.clone())
    }

    async fn find_poll(&self, thread_id: i64) -> Result<Option<ForumPollRecord>, ObolError> {
        Ok(self.data.read().unwrap().polls.get(&thread_id).cloned())
    }

    async fn list_forum_threads(&self, max_rank: i16) -> Result<Vec<ForumThreadSummary>, ObolError> {
        let d = self.data.read().unwrap();
        let mut out: Vec<_> = d
            .threads
            .values()
            .filter(|t| t.min_read_rank <= max_rank)
            .map(|t| {
                let post_count = d.posts.iter().filter(|p| p.thread_id == t.id).count() as i32;
                let author_username = d
                    .users
                    .get(&t.author_id)
                    .map(|u| u.username.clone())
                    .unwrap_or_else(|| format!("user#{}", t.author_id));
                ForumThreadSummary {
                    id: t.id,
                    forum_id: t.forum_id,
                    forum_name: format!("Forum #{}", t.forum_id),
                    author_username,
                    title: t.title.clone(),
                    min_read_rank: t.min_read_rank,
                    post_count,
                    created_at: t.created_at,
                }
            })
            .collect();
        out.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(out)
    }

    async fn vote_poll(&self, thread_id: i64, user_id: i64, answer_index: usize) -> Result<PortalPollView, ObolError> {
        let mut d = self.data.write().unwrap();
        let poll = d.polls.get_mut(&thread_id).ok_or_else(|| ObolError::NotFound("poll".into()))?;
        if poll.is_closed {
            return Err(ObolError::Validation("poll is closed".into()));
        }
        if answer_index >= poll.answers.len() {
            return Err(ObolError::Validation("invalid poll answer index".into()));
        }
        poll.votes.insert(user_id, answer_index);
        let mut counts = vec![0i64; poll.answers.len()];
        for &idx in poll.votes.values() {
            if let Some(c) = counts.get_mut(idx) {
                *c += 1;
            }
        }
        Ok(PortalPollView {
            thread_id,
            question: poll.question.clone(),
            answers: poll.answers.clone(),
            counts,
        })
    }

    async fn portal_summary(&self) -> Result<PortalSummary, ObolError> {
        let d = self.data.read().unwrap();
        let mut recent_releases: Vec<PortalReleaseItem> = d
            .torrents
            .values()
            .filter(|t| t.deleted_at.is_none())
            .filter_map(|t| {
                let g = d.tgroups.get(&t.group_id)?;
                let uname = d.users.get(&t.uploader_id).map(|u| u.username.clone()).unwrap_or_default();
                Some(PortalReleaseItem {
                    group_id: g.id,
                    torrent_id: t.id,
                    name: g.name.clone(),
                    category: g.category.clone(),
                    release_year: g.release_year,
                    record_label: g.record_label.clone(),
                    tags: g.tags.clone(),
                    media: t.media.clone(),
                    format: t.format.clone(),
                    encoding: t.encoding.clone(),
                    size_bytes: t.size_bytes,
                    log_score: t.log_score,
                    seeders: t.seeders,
                    leechers: t.leechers,
                    snatched: t.snatched,
                    freeleech_type: t.freeleech_type,
                    uploader_username: uname,
                    created_at: t.created_at,
                })
            })
            .collect();
        recent_releases.sort_by(|a, b| b.torrent_id.cmp(&a.torrent_id));
        recent_releases.truncate(10);

        let mut threads: Vec<_> = d
            .threads
            .values()
            .filter(|t| t.min_read_rank <= 100)
            .map(|t| ForumThreadSummary {
                id: t.id,
                forum_id: t.forum_id,
                forum_name: format!("Forum #{}", t.forum_id),
                author_username: d.users.get(&t.author_id).map(|u| u.username.clone()).unwrap_or_default(),
                title: t.title.clone(),
                min_read_rank: t.min_read_rank,
                post_count: d.posts.iter().filter(|p| p.thread_id == t.id).count() as i32,
                created_at: t.created_at,
            })
            .collect();
        threads.sort_by(|a, b| b.id.cmp(&a.id));
        threads.truncate(5);

        let mut counts_by_user: HashMap<i64, i64> = HashMap::new();
        for t in d.torrents.values().filter(|t| t.deleted_at.is_none()) {
            *counts_by_user.entry(t.uploader_id).or_default() += 1;
        }
        let mut top_uploaders: Vec<_> = counts_by_user
            .into_iter()
            .map(|(uid, uploads)| PortalLeaderboardEntry {
                username: d.users.get(&uid).map(|u| u.username.clone()).unwrap_or_default(),
                uploads,
            })
            .collect();
        top_uploaders.sort_by(|a, b| b.uploads.cmp(&a.uploads));
        top_uploaders.truncate(5);

        let featured_poll = d.polls.values().next().map(|p| {
            let mut counts = vec![0i64; p.answers.len()];
            for &idx in p.votes.values() {
                if let Some(c) = counts.get_mut(idx) {
                    *c += 1;
                }
            }
            PortalPollView {
                thread_id: p.thread_id,
                question: p.question.clone(),
                answers: p.answers.clone(),
                counts,
            }
        });

        Ok(PortalSummary {
            users_count: d.users.len() as i64,
            groups_count: d.tgroups.len() as i64,
            torrents_count: d.torrents.values().filter(|t| t.deleted_at.is_none()).count() as i64,
            requests_count: d.requests.len() as i64,
            requests_filled_count: d.requests.values().filter(|r| r.filled_torrent_id.is_some()).count() as i64,
            collages_count: d.collages.len() as i64,
            threads_count: d.threads.len() as i64,
            total_snatches: d.torrents.values().map(|t| t.snatched as i64).sum(),
            recent_releases,
            recent_threads: threads,
            top_uploaders,
            featured_poll,
        })
    }

    async fn send_pm(&self, sender_id: i64, recipient_id: i64, subject: &str, body_enc: Vec<u8>) -> Result<(i64, PmMessageView), ObolError> {
        let mut d = self.data.write().unwrap();
        if !d.users.contains_key(&recipient_id) {
            return Err(ObolError::NotFound("recipient user".into()));
        }
        let cid = alloc_id(&mut d);
        let mid = alloc_id(&mut d);
        let msg = PmMessageView {
            id: mid,
            conversation_id: cid,
            sender_id,
            body_enc,
            created_at: Utc::now(),
        };
        d.pm_convos.insert(cid, (subject.to_string(), vec![sender_id, recipient_id], vec![msg.clone()]));
        Ok((cid, msg))
    }

    async fn list_pm_messages(&self, conversation_id: i64, viewer_id: i64) -> Result<Vec<PmMessageView>, ObolError> {
        let d = self.data.read().unwrap();
        let (_, participants, msgs) = d
            .pm_convos
            .get(&conversation_id)
            .ok_or_else(|| ObolError::NotFound("conversation".into()))?;
        if !participants.contains(&viewer_id) {
            return Err(ObolError::Forbidden("not a participant in conversation".into()));
        }
        Ok(msgs.clone())
    }

    async fn list_bonus_items(&self) -> Result<Vec<BonusItemRecord>, ObolError> {
        Ok(self.data.read().unwrap().bonus_items.clone())
    }

    async fn purchase_bonus_item(&self, user_id: i64, slug: &str) -> Result<UserRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let item = d
            .bonus_items
            .iter()
            .find(|i| i.slug == slug)
            .cloned()
            .ok_or_else(|| ObolError::NotFound("bonus item".into()))?;
        let u = d.users.get_mut(&user_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
        if u.bonus_points < item.cost_points {
            return Err(ObolError::Validation("insufficient Obol bonus points".into()));
        }
        u.bonus_points -= item.cost_points;
        match item.effect_type.as_str() {
            "add_tokens" => u.fl_tokens += item.effect_value,
            "add_invite" => u.invites += item.effect_value,
            _ => {}
        }
        Ok(u.clone())
    }

    async fn credit_donation(&self, user_id: i64, chain: &str, txid: &str, amount_native: &str, amount_eur: f64) -> Result<DonationRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        if d.donations.iter().any(|don| don.chain == chain && don.txid == txid) {
            return Err(ObolError::Conflict(format!("duplicate donation txid {txid}")));
        }
        let u = d.users.get_mut(&user_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
        u.donor_rank += 1;
        let id = alloc_id(&mut d);
        let rec = DonationRecord {
            id,
            user_id,
            chain: chain.into(),
            txid: txid.into(),
            amount_native: amount_native.into(),
            amount_eur,
            created_at: Utc::now(),
        };
        d.donations.push(rec.clone());
        Ok(rec)
    }

    async fn create_report(&self, reporter_id: i64, torrent_id: i64, report_type: &str, comment: &str) -> Result<ReportRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let id = alloc_id(&mut d);
        let rep = ReportRecord {
            id,
            reporter_id,
            torrent_id,
            report_type: report_type.into(),
            user_comment: comment.into(),
            resolver_id: None,
            staff_comment: String::new(),
            status: "new".into(),
            created_at: Utc::now(),
        };
        d.reports.insert(id, rep.clone());
        Ok(rep)
    }

    async fn moderate_user(&self, target_id: i64, new_class_id: Option<i16>, enabled: Option<bool>, title_bbcode: Option<String>, note: &str, actor_id: i64) -> Result<UserRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let u = d.users.get_mut(&target_id).ok_or_else(|| ObolError::NotFound("user".into()))?;
        if let Some(cid) = new_class_id {
            u.primary_class_id = cid;
        }
        if let Some(en) = enabled {
            u.enabled = en;
        }
        if let Some(t) = title_bbcode {
            u.title_bbcode = t;
        }
        let updated = u.clone();
        if !note.trim().is_empty() {
            let aid = alloc_id(&mut d);
            d.audit_trail.push(AuditEntryRecord {
                id: aid,
                user_id: target_id,
                actor_id: Some(actor_id),
                event_type: "moderation".into(),
                note: note.into(),
                created_at: Utc::now(),
            });
        }
        Ok(updated)
    }

    async fn create_expunge_request(&self, user_id: i64, target_type: &str, reason: &str) -> Result<ExpungeRequestRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let id = alloc_id(&mut d);
        let rec = ExpungeRequestRecord {
            id,
            user_id,
            target_type: target_type.into(),
            reason: reason.into(),
            status: "pending".into(),
            handled_by: None,
            created_at: Utc::now(),
            handled_at: None,
        };
        d.expunge_requests.insert(id, rec.clone());
        Ok(rec)
    }

    async fn resolve_expunge_request(&self, req_id: i64, approve: bool, actor_id: i64) -> Result<ExpungeRequestRecord, ObolError> {
        let mut d = self.data.write().unwrap();
        let (uid, target_type) = {
            let r = d.expunge_requests.get_mut(&req_id).ok_or_else(|| ObolError::NotFound("expunge request".into()))?;
            r.status = if approve { "approved" } else { "denied" }.into();
            r.handled_by = Some(actor_id);
            r.handled_at = Some(Utc::now());
            (r.user_id, r.target_type.clone())
        };
        if approve && (target_type == "ip" || target_type == "all_pii") {
            d.ip_history.retain(|h| h.user_id != uid);
        }
        let aid = alloc_id(&mut d);
        d.audit_trail.push(AuditEntryRecord {
            id: aid,
            user_id: uid,
            actor_id: Some(actor_id),
            event_type: "expunge".into(),
            note: format!("Expunge request #{req_id} ({target_type}) {}", if approve { "approved" } else { "denied" }),
            created_at: Utc::now(),
        });
        Ok(d.expunge_requests.get(&req_id).unwrap().clone())
    }

    async fn list_audit_trail(&self, user_id: i64) -> Result<Vec<AuditEntryRecord>, ObolError> {
        Ok(self.data.read().unwrap().audit_trail.iter().filter(|a| a.user_id == user_id).cloned().collect())
    }

    async fn load_tracker_bootstrap(&self) -> Result<(Vec<(Vec<u8>, PasskeyAccount)>, Vec<([u8; 20], TorrentSwarmMeta)>), ObolError> {
        let d = self.data.read().unwrap();
        let passkeys = d
            .users
            .values()
            .map(|u| {
                (
                    u.passkey_hmac.clone(),
                    PasskeyAccount {
                        user_id: u.id,
                        enabled: u.enabled,
                        can_leech: u.can_leech,
                    },
                )
            })
            .collect();
        let torrents = d
            .torrents
            .values()
            .filter(|t| t.deleted_at.is_none())
            .filter_map(|t| {
                let ih: [u8; 20] = t.infohash.as_slice().try_into().ok()?;
                Some((
                    ih,
                    TorrentSwarmMeta {
                        torrent_id: t.id,
                        freeleech: t.freeleech_type,
                    },
                ))
            })
            .collect();
        Ok((passkeys, torrents))
    }

    async fn apply_tracker_deltas(&self, deltas: &[TrackerDelta]) -> Result<(), ObolError> {
        let mut d = self.data.write().unwrap();
        for delta in deltas {
            if let Some(u) = d.users.get_mut(&delta.user_id) {
                u.uploaded_bytes = u.uploaded_bytes.saturating_add(delta.uploaded_delta as i64);
                u.downloaded_bytes = u.downloaded_bytes.saturating_add(delta.downloaded_delta as i64);
            }
            if delta.snatched {
                if let Some(t) = d.torrents.get_mut(&delta.torrent_id) {
                    t.snatched += 1;
                }
            }
        }
        Ok(())
    }

    async fn purge_expired_pii(&self, now: DateTime<Utc>) -> Result<PurgeSummary, ObolError> {
        let mut d = self.data.write().unwrap();
        let before_ip = d.ip_history.len();
        d.ip_history.retain(|r| r.expires_at > now);
        let before_sess = d.sessions.len();
        d.sessions.retain(|_, s| s.expires_at > now);
        Ok(PurgeSummary {
            ip_history_deleted: (before_ip - d.ip_history.len()) as u64,
            sessions_deleted: (before_sess - d.sessions.len()) as u64,
            error_logs_deleted: 0,
        })
    }

    async fn record_redacted_error(&self, method: &str, path: &str, status: i16, message: &str, meta: serde_json::Value) -> Result<(), ObolError> {
        self.data
            .write()
            .unwrap()
            .errors
            .push((status, format!("{method} {path}"), message.into(), meta));
        Ok(())
    }
}
