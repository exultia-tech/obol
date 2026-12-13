use crate::middleware::{created_json, ok_json, ApiError, AuthViewer, EndpointPolicy, ScopedAuth};
use crate::state::AppState;
use crate::store::CreateTorrentInput;
use crate::zip_util::build_stored_zip;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration, Utc};
use obol_bencode::{canonicalize_torrent_upload, splice_download_torrent};
use obol_core::ObolError;
use obol_tracker::TorrentSwarmMeta;
use serde::Deserialize;

pub struct UploadTorrentPolicy;
impl EndpointPolicy for UploadTorrentPolicy {
    const SCOPE: &'static str = "torrents:write";
    const CAP: &'static str = "torrents:upload";
}

#[derive(Deserialize)]
pub struct UploadTorrentPayload {
    pub group_id: Option<i64>,
    pub category: String,
    pub release_type: Option<String>,
    pub group_name: String,
    pub release_year: Option<i16>,
    pub record_label: Option<String>,
    pub catalogue_number: Option<String>,
    pub tags: Vec<String>,
    pub media: String,
    pub format: String,
    pub encoding: String,
    pub remastered: Option<bool>,
    pub remaster_year: Option<i16>,
    pub remaster_title: Option<String>,
    pub torrent_base64: String,
    pub log_base64: Option<String>,
}

pub async fn upload_torrent(
    State(state): State<AppState>,
    ScopedAuth(viewer, _): ScopedAuth<UploadTorrentPolicy>,
    Json(body): Json<UploadTorrentPayload>,
) -> Result<Response, ApiError> {

    if !state
        .limiter
        .check_and_increment(&viewer.user.id.to_string(), "upload", 20, 60)
    {
        return Err(ApiError(ObolError::RateLocked("upload rate limit exceeded".into())));
    }

    if let Some(ry) = body.remaster_year {
        if !(1850..=2100).contains(&ry) {
            return Err(ApiError(ObolError::Validation("invalid remaster year".into())));
        }
    }

    let raw_torrent = STANDARD
        .decode(body.torrent_base64.trim())
        .map_err(|_| ApiError(ObolError::Validation("invalid torrent_base64".into())))?;
    let canon = canonicalize_torrent_upload(&raw_torrent, &state.config.source_flag)
        .map_err(|e| ApiError(ObolError::Validation(e.to_string())))?;

    let (has_log, log_score, log_checksum_ok) = if let Some(lb64) = &body.log_base64 {
        let log_bytes = STANDARD
            .decode(lb64.trim())
            .map_err(|_| ApiError(ObolError::Validation("invalid log_base64".into())))?;
        let parsed = state.sandbox.parse_log(&log_bytes).await.map_err(ApiError)?;
        (true, parsed.score, parsed.checksum_ok)
    } else {
        (false, 0, false)
    };

    let (group, tor) = state
        .store
        .create_torrent(CreateTorrentInput {
            group_id: body.group_id,
            category: body.category,
            release_type: body.release_type.unwrap_or_else(|| "archive".into()),
            group_name: body.group_name,
            release_year: body.release_year,
            record_label: body.record_label.unwrap_or_default(),
            catalogue_number: body.catalogue_number.unwrap_or_default(),
            tags: body.tags,
            uploader_id: viewer.user.id,
            infohash: canon.infohash,
            info_bytes: canon.info_bytes,
            media: body.media,
            format: body.format,
            encoding: body.encoding,
            remastered: body.remastered.unwrap_or(false),
            remaster_year: body.remaster_year,
            remaster_title: body.remaster_title.unwrap_or_default(),
            size_bytes: canon.size_bytes as i64,
            file_list: canon.files,
            has_log,
            log_score,
            log_checksum_ok,
        })
        .await
        .map_err(ApiError)?;

    state.tracker.upsert_torrent(
        canon.infohash,
        TorrentSwarmMeta {
            torrent_id: tor.id,
            freeleech: tor.freeleech_type,
        },
    );

    Ok(created_json(serde_json::json!({
        "group_id": group.id,
        "torrent_id": tor.id,
        "infohash": hex::encode(&tor.infohash),
        "size_bytes": tor.size_bytes,
        "log_score": tor.log_score
    })))
}

#[derive(Deserialize)]
pub struct SearchTorrentsQuery {
    pub q: Option<String>,
    pub category: Option<String>,
    pub tag: Option<String>,
}

pub async fn search_torrents(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Query(query): Query<SearchTorrentsQuery>,
) -> Result<Response, ApiError> {
    viewer.require_scope_if_token("torrents:read")?;
    viewer.require_cap("torrents:read")?;
    if !state
        .limiter
        .check_and_increment(&viewer.user.id.to_string(), "search_torrents", 60, 60)
    {
        return Err(ApiError(ObolError::RateLocked("search rate limit exceeded".into())));
    }

    let items = state
        .store
        .search_torrents(
            query.q.as_deref().unwrap_or(""),
            query.category.as_deref(),
            query.tag.as_deref(),
        )
        .await
        .map_err(ApiError)?;

    let out: Vec<_> = items
        .into_iter()
        .map(|(g, tors)| {
            serde_json::json!({
                "id": g.id,
                "name": g.name,
                "category": g.category,
                "release_year": g.release_year,
                "tags": g.tags,
                "torrents": tors.into_iter().map(|t| serde_json::json!({
                    "id": t.id,
                    "media": t.media,
                    "format": t.format,
                    "encoding": t.encoding,
                    "size_bytes": t.size_bytes,
                    "has_log": t.has_log,
                    "log_score": t.log_score,
                    "seeders": t.seeders,
                    "leechers": t.leechers,
                    "snatched": t.snatched
                })).collect::<Vec<_>>()
            })
        })
        .collect();
    Ok(ok_json(out))
}

pub async fn get_group(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(group_id): Path<i64>,
) -> Result<Response, ApiError> {
    viewer.require_scope_if_token("torrents:read")?;
    let Some((g, tors)) = state.store.find_group(group_id).await.map_err(ApiError)? else {
        return Err(ApiError(ObolError::NotFound("torrent group".into())));
    };
    Ok(ok_json(serde_json::json!({
        "group": g,
        "torrents": tors
    })))
}

pub async fn download_torrent(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(torrent_id): Path<i64>,
) -> Result<Response, ApiError> {
    viewer.require_scope_if_token("torrents:read")?;
    viewer.require_cap("torrents:download")?;

    if !viewer.user.can_leech {
        return Err(ApiError(ObolError::Forbidden(
            "leech privileges suspended (ratio watch active)".into(),
        )));
    }

    let tor = state
        .store
        .find_torrent(torrent_id)
        .await
        .map_err(ApiError)?
        .ok_or_else(|| ApiError(ObolError::NotFound("torrent".into())))?;

    let passkey_bytes = state
        .keyring
        .db_decrypt("users.passkey", &viewer.user.passkey_enc)
        .map_err(ApiError)?;
    let passkey = String::from_utf8(passkey_bytes)
        .map_err(|_| ApiError(ObolError::Crypto("passkey utf8".into())))?;

    let announce_url = format!(
        "{}/{}",
        state.config.tracker_public_url.trim_end_matches('/'),
        passkey
    );
    let bytes = splice_download_torrent(
        &tor.info_bytes,
        &announce_url,
        &[vec![announce_url.clone()]],
        Some(&format!("Obol Torrent #{}", tor.id)),
    );
    state
        .metrics
        .torrent_downloads
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-bittorrent"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"obol-{}.torrent\"", tor.id))
            .unwrap(),
    );
    Ok((StatusCode::OK, headers, bytes).into_response())
}

/// POST-only CSRF-protected mutation for activating a sponsored bandwidth grant token.
pub async fn spend_fl_token(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(torrent_id): Path<i64>,
) -> Result<Response, ApiError> {
    viewer.require_scope_if_token("torrents:write")?;
    viewer.require_cap("torrents:download")?;
    let exp = Utc::now() + Duration::days(30);
    state
        .store
        .activate_fl_token(viewer.user.id, torrent_id, exp)
        .await
        .map_err(ApiError)?;
    state.tracker.activate_token(viewer.user.id, torrent_id, exp);
    Ok(ok_json(serde_json::json!({
        "torrent_id": torrent_id,
        "expires_at": exp
    })))
}

#[derive(Deserialize)]
pub struct CollectorPayload {
    pub target_user_id: Option<i64>,
    pub torrent_ids: Vec<i64>,
}

/// Collector ZIP download enforcing BOTH `can_leech` and owner/staff authorization guard.
pub async fn download_collector_zip(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CollectorPayload>,
) -> Result<Response, ApiError> {
    viewer.require_scope_if_token("torrents:read")?;
    viewer.require_cap("torrents:zip")?;

    if !viewer.user.can_leech {
        return Err(ApiError(ObolError::Forbidden(
            "leech privileges suspended".into(),
        )));
    }
    if let Some(target_uid) = body.target_user_id {
        if target_uid != viewer.user.id && !viewer.actor.is_staff {
            return Err(ApiError(ObolError::Forbidden(
                "cannot collect another steward's queued packages".into(),
            )));
        }
    }
    if body.torrent_ids.is_empty() || body.torrent_ids.len() > 100 {
        return Err(ApiError(ObolError::Validation(
            "torrent_ids must contain 1..100 entries".into(),
        )));
    }

    let passkey_bytes = state
        .keyring
        .db_decrypt("users.passkey", &viewer.user.passkey_enc)
        .map_err(ApiError)?;
    let passkey = String::from_utf8(passkey_bytes)
        .map_err(|_| ApiError(ObolError::Crypto("passkey utf8".into())))?;
    let announce_url = format!(
        "{}/{}",
        state.config.tracker_public_url.trim_end_matches('/'),
        passkey
    );

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for tid in body.torrent_ids {
        if let Some(tor) = state.store.find_torrent(tid).await.map_err(ApiError)? {
            let bytes = splice_download_torrent(&tor.info_bytes, &announce_url, &[], None);
            files.push((format!("obol-{tid}.torrent"), bytes));
        }
    }
    if files.is_empty() {
        return Err(ApiError(ObolError::NotFound("no valid torrents to collect".into())));
    }
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    let zip_bytes = build_stored_zip(&refs);

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"obol-collection.zip\""),
    );
    Ok((StatusCode::OK, headers, zip_bytes).into_response())
}

#[derive(Deserialize)]
pub struct RenameTagPayload {
    pub old_name: String,
    pub new_name: String,
}

/// POST-only + CSRF-protected tag rename avoiding unsafe state-changing GET requests.
pub async fn rename_tag(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<RenameTagPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("users:mod")?;
    let changed = state
        .store
        .rename_tag(body.old_name.trim(), body.new_name.trim())
        .await
        .map_err(ApiError)?;
    Ok(ok_json(serde_json::json!({ "groups_updated": changed })))
}
