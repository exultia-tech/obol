pub mod memory;
pub mod postgres;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use obol_bencode::TorrentFileEntry;
use obol_core::auth::LoginWatchState;
use obol_core::ObolError;
use obol_tracker::{FreeleechMode, PasskeyAccount, TorrentSwarmMeta, TrackerDelta};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserClass {
    pub id: i16,
    pub slug: String,
    pub name: String,
    pub rank_level: i16,
    pub is_staff: bool,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: i64,
    pub username: String,
    pub email_enc: Vec<u8>,
    pub email_hmac: Vec<u8>,
    pub password_hash: String,
    pub passkey_enc: Vec<u8>,
    pub passkey_hmac: Vec<u8>,
    pub primary_class_id: i16,
    pub custom_capabilities: Vec<String>,
    pub enabled: bool,
    pub locked_reason: Option<String>,
    pub enforce_mfa: bool,
    pub disable_ip_history: bool,
    pub title_bbcode: String,
    pub paranoia: Vec<String>,
    pub donor_rank: i16,
    pub donor_icon_link: String,
    pub donor_hover_text: String,
    pub uploaded_bytes: i64,
    pub downloaded_bytes: i64,
    pub bonus_points: f64,
    pub fl_tokens: i32,
    pub invites: i32,
    pub can_leech: bool,
    pub totp_secret_enc: Option<Vec<u8>>,
    pub recovery_hashes: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: Uuid,
    pub user_id: i64,
    pub token_hash: Vec<u8>,
    pub csrf_secret: Vec<u8>,
    pub ip_enc: Vec<u8>,
    pub ip_hmac: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenRecord {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub token_hash: Vec<u8>,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpHistoryRecord {
    pub id: i64,
    pub user_id: i64,
    pub ip_enc: Vec<u8>,
    pub ip_hmac: Vec<u8>,
    pub seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpungeRequestRecord {
    pub id: i64,
    pub user_id: i64,
    pub target_type: String,
    pub reason: String,
    pub status: String,
    pub handled_by: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub handled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentGroupRecord {
    pub id: i64,
    pub category: String,
    pub release_type: String,
    pub name: String,
    pub release_year: Option<i16>,
    pub record_label: String,
    pub catalogue_number: String,
    pub wiki_body_bbcode: String,
    pub wiki_image_url: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorrentRecord {
    pub id: i64,
    pub group_id: i64,
    pub uploader_id: i64,
    pub infohash: Vec<u8>,
    pub info_bytes: Vec<u8>,
    pub media: String,
    pub format: String,
    pub encoding: String,
    pub remastered: bool,
    pub remaster_year: Option<i16>,
    pub remaster_title: String,
    pub size_bytes: i64,
    pub file_list: Vec<TorrentFileEntry>,
    pub has_log: bool,
    pub log_score: i16,
    pub log_checksum_ok: bool,
    pub freeleech_type: FreeleechMode,
    pub seeders: i32,
    pub leechers: i32,
    pub snatched: i32,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTorrentInput {
    pub group_id: Option<i64>,
    pub category: String,
    pub release_type: String,
    pub group_name: String,
    pub release_year: Option<i16>,
    pub record_label: String,
    pub catalogue_number: String,
    pub tags: Vec<String>,
    pub uploader_id: i64,
    pub infohash: [u8; 20],
    pub info_bytes: Vec<u8>,
    pub media: String,
    pub format: String,
    pub encoding: String,
    pub remastered: bool,
    pub remaster_year: Option<i16>,
    pub remaster_title: String,
    pub size_bytes: i64,
    pub file_list: Vec<TorrentFileEntry>,
    pub has_log: bool,
    pub log_score: i16,
    pub log_checksum_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRecord {
    pub id: i64,
    pub creator_id: i64,
    pub category: String,
    pub title: String,
    pub release_year: Option<i16>,
    pub description_bbcode: String,
    pub bounty_bytes: i64,
    pub filled_torrent_id: Option<i64>,
    pub filler_id: Option<i64>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollageRecord {
    pub id: i64,
    pub owner_id: i64,
    pub category: String,
    pub name: String,
    pub description_bbcode: String,
    pub group_ids: Vec<i64>,
    pub is_locked: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumThreadRecord {
    pub id: i64,
    pub forum_id: i16,
    pub author_id: i64,
    pub title: String,
    pub min_read_rank: i16,
    pub is_locked: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumPostRecord {
    pub id: i64,
    pub thread_id: i64,
    pub author_id: i64,
    pub body_bbcode: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumPollRecord {
    pub thread_id: i64,
    pub question: String,
    pub answers: Vec<String>,
    pub votes: std::collections::HashMap<i64, usize>,
    pub is_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PmMessageView {
    pub id: i64,
    pub conversation_id: i64,
    pub sender_id: i64,
    pub body_enc: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BonusItemRecord {
    pub id: i16,
    pub slug: String,
    pub label: String,
    pub cost_points: f64,
    pub effect_type: String,
    pub effect_value: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DonationRecord {
    pub id: i64,
    pub user_id: i64,
    pub chain: String,
    pub txid: String,
    pub amount_native: String,
    pub amount_eur: f64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRecord {
    pub id: i64,
    pub reporter_id: i64,
    pub torrent_id: i64,
    pub report_type: String,
    pub user_comment: String,
    pub resolver_id: Option<i64>,
    pub staff_comment: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntryRecord {
    pub id: i64,
    pub user_id: i64,
    pub actor_id: Option<i64>,
    pub event_type: String,
    pub note: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeSummary {
    pub ip_history_deleted: u64,
    pub sessions_deleted: u64,
    pub error_logs_deleted: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForumThreadSummary {
    pub id: i64,
    pub forum_id: i16,
    pub forum_name: String,
    pub author_username: String,
    pub title: String,
    pub min_read_rank: i16,
    pub post_count: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalReleaseItem {
    pub group_id: i64,
    pub torrent_id: i64,
    pub name: String,
    pub category: String,
    pub release_year: Option<i16>,
    pub record_label: String,
    pub tags: Vec<String>,
    pub media: String,
    pub format: String,
    pub encoding: String,
    pub size_bytes: i64,
    pub log_score: i16,
    pub seeders: i32,
    pub leechers: i32,
    pub snatched: i32,
    pub freeleech_type: FreeleechMode,
    pub uploader_username: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalPollView {
    pub thread_id: i64,
    pub question: String,
    pub answers: Vec<String>,
    pub counts: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalLeaderboardEntry {
    pub username: String,
    pub uploads: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalSummary {
    pub users_count: i64,
    pub groups_count: i64,
    pub torrents_count: i64,
    pub requests_count: i64,
    pub requests_filled_count: i64,
    pub collages_count: i64,
    pub threads_count: i64,
    pub total_snatches: i64,
    pub recent_releases: Vec<PortalReleaseItem>,
    pub recent_threads: Vec<ForumThreadSummary>,
    pub top_uploaders: Vec<PortalLeaderboardEntry>,
    pub featured_poll: Option<PortalPollView>,
}

#[async_trait]
pub trait ObolStore: Send + Sync {
    async fn class_by_id(&self, id: i16) -> Result<UserClass, ObolError>;
    async fn create_user(
        &self,
        username: &str,
        email_enc: Vec<u8>,
        email_hmac: Vec<u8>,
        password_hash: String,
        passkey_enc: Vec<u8>,
        passkey_hmac: Vec<u8>,
    ) -> Result<UserRecord, ObolError>;
    async fn find_user_by_id(&self, id: i64) -> Result<Option<UserRecord>, ObolError>;
    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, ObolError>;
    async fn find_user_by_email_hmac(&self, email_hmac: &[u8]) -> Result<Option<UserRecord>, ObolError>;
    async fn set_totp(&self, user_id: i64, totp_enc: Vec<u8>, recovery_hashes: Vec<String>) -> Result<(), ObolError>;
    async fn consume_recovery_hash(&self, user_id: i64, index: usize) -> Result<(), ObolError>;

    async fn is_ip_banned(&self, ip_str: &str) -> Result<bool, ObolError>;
    async fn get_login_watch(&self, ip_hmac: &[u8]) -> Result<LoginWatchState, ObolError>;
    async fn save_login_watch(&self, ip_hmac: &[u8], user_id: Option<i64>, state: &LoginWatchState) -> Result<(), ObolError>;
    async fn is_asn_known(&self, user_id: i64, ip_str: &str) -> Result<(bool, Option<i64>), ObolError>;
    async fn trust_asn(&self, user_id: i64, asn: i64) -> Result<(), ObolError>;
    async fn record_ip_history(&self, user_id: i64, ip_enc: Vec<u8>, ip_hmac: Vec<u8>) -> Result<(), ObolError>;
    async fn list_ip_history(&self, user_id: i64) -> Result<Vec<IpHistoryRecord>, ObolError>;

    async fn create_session(&self, sess: SessionRecord) -> Result<(), ObolError>;
    async fn find_session_by_token_hash(&self, token_hash: &[u8]) -> Result<Option<SessionRecord>, ObolError>;
    async fn revoke_session(&self, id: Uuid) -> Result<(), ObolError>;

    async fn create_api_token(&self, user_id: i64, name: &str, token_hash: Vec<u8>, prefix: &str, scopes: Vec<String>) -> Result<ApiTokenRecord, ObolError>;
    async fn find_api_token_by_hash(&self, token_hash: &[u8]) -> Result<Option<ApiTokenRecord>, ObolError>;
    async fn list_api_tokens(&self, user_id: i64) -> Result<Vec<ApiTokenRecord>, ObolError>;
    async fn revoke_api_token(&self, user_id: i64, token_id: i64) -> Result<bool, ObolError>;

    async fn create_torrent(&self, input: CreateTorrentInput) -> Result<(TorrentGroupRecord, TorrentRecord), ObolError>;
    async fn search_torrents(&self, query: &str, category: Option<&str>, tag: Option<&str>) -> Result<Vec<(TorrentGroupRecord, Vec<TorrentRecord>)>, ObolError>;
    async fn find_group(&self, group_id: i64) -> Result<Option<(TorrentGroupRecord, Vec<TorrentRecord>)>, ObolError>;
    async fn find_torrent(&self, torrent_id: i64) -> Result<Option<TorrentRecord>, ObolError>;
    async fn activate_fl_token(&self, user_id: i64, torrent_id: i64, expires_at: DateTime<Utc>) -> Result<(), ObolError>;
    async fn has_active_fl_token(&self, user_id: i64, torrent_id: i64, now: DateTime<Utc>) -> Result<bool, ObolError>;
    async fn rename_tag(&self, old_name: &str, new_name: &str) -> Result<u64, ObolError>;

    async fn create_request(&self, creator_id: i64, category: &str, title: &str, year: Option<i16>, desc: &str, bounty_bytes: i64) -> Result<RequestRecord, ObolError>;
    async fn list_requests(&self, query: &str) -> Result<Vec<RequestRecord>, ObolError>;
    async fn vote_request(&self, request_id: i64, user_id: i64, bounty_bytes: i64) -> Result<RequestRecord, ObolError>;
    async fn remove_request_bounty(&self, request_id: i64, user_id: i64, actor_id: i64) -> Result<i64, ObolError>;
    async fn find_request(&self, request_id: i64) -> Result<Option<RequestRecord>, ObolError>;

    async fn create_collage(&self, owner_id: i64, category: &str, name: &str, desc: &str) -> Result<CollageRecord, ObolError>;
    async fn list_collages(&self) -> Result<Vec<CollageRecord>, ObolError>;
    async fn add_collage_group(&self, collage_id: i64, group_id: i64, user_id: i64) -> Result<(), ObolError>;
    async fn toggle_bookmark(&self, user_id: i64, object_type: &str, object_id: i64, add: bool) -> Result<(), ObolError>;
    async fn list_bookmarks(&self, user_id: i64, object_type: &str) -> Result<Vec<i64>, ObolError>;

    async fn create_forum_thread(&self, forum_id: i16, author_id: i64, title: &str, body: &str, min_read_rank: i16) -> Result<(ForumThreadRecord, ForumPostRecord), ObolError>;
    async fn list_forum_threads(&self, max_rank: i16) -> Result<Vec<ForumThreadSummary>, ObolError>;
    async fn find_forum_thread(&self, thread_id: i64) -> Result<Option<(ForumThreadRecord, Vec<ForumPostRecord>)>, ObolError>;
    async fn create_poll(&self, thread_id: i64, question: &str, answers: Vec<String>) -> Result<ForumPollRecord, ObolError>;
    async fn remove_poll_answer(&self, thread_id: i64, answer_index: usize) -> Result<ForumPollRecord, ObolError>;
    async fn find_poll(&self, thread_id: i64) -> Result<Option<ForumPollRecord>, ObolError>;
    async fn vote_poll(&self, thread_id: i64, user_id: i64, answer_index: usize) -> Result<PortalPollView, ObolError>;
    async fn portal_summary(&self) -> Result<PortalSummary, ObolError>;

    async fn send_pm(&self, sender_id: i64, recipient_id: i64, subject: &str, body_enc: Vec<u8>) -> Result<(i64, PmMessageView), ObolError>;
    async fn list_pm_messages(&self, conversation_id: i64, viewer_id: i64) -> Result<Vec<PmMessageView>, ObolError>;

    async fn list_bonus_items(&self) -> Result<Vec<BonusItemRecord>, ObolError>;
    async fn purchase_bonus_item(&self, user_id: i64, slug: &str) -> Result<UserRecord, ObolError>;
    async fn credit_donation(&self, user_id: i64, chain: &str, txid: &str, amount_native: &str, amount_eur: f64) -> Result<DonationRecord, ObolError>;

    async fn create_report(&self, reporter_id: i64, torrent_id: i64, report_type: &str, comment: &str) -> Result<ReportRecord, ObolError>;
    async fn moderate_user(&self, target_id: i64, new_class_id: Option<i16>, enabled: Option<bool>, title_bbcode: Option<String>, note: &str, actor_id: i64) -> Result<UserRecord, ObolError>;
    async fn create_expunge_request(&self, user_id: i64, target_type: &str, reason: &str) -> Result<ExpungeRequestRecord, ObolError>;
    async fn resolve_expunge_request(&self, req_id: i64, approve: bool, actor_id: i64) -> Result<ExpungeRequestRecord, ObolError>;
    async fn list_audit_trail(&self, user_id: i64) -> Result<Vec<AuditEntryRecord>, ObolError>;

    async fn load_tracker_bootstrap(&self) -> Result<(Vec<(Vec<u8>, PasskeyAccount)>, Vec<([u8; 20], TorrentSwarmMeta)>), ObolError>;
    async fn apply_tracker_deltas(&self, deltas: &[TrackerDelta]) -> Result<(), ObolError>;
    async fn purge_expired_pii(&self, now: DateTime<Utc>) -> Result<PurgeSummary, ObolError>;
    async fn record_redacted_error(&self, method: &str, path: &str, status: i16, message: &str, meta: serde_json::Value) -> Result<(), ObolError>;
}
