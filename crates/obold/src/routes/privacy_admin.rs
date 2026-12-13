use crate::middleware::{created_json, ok_json, ApiError, AuthViewer};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::response::Response;
use axum::Json;
use chrono::Utc;
use obol_core::crypto::constant_time_eq_str;
use obol_core::ObolError;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct CreateExpungePayload {
    pub target_type: String,
    pub reason: String,
}

pub async fn request_expunge(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreateExpungePayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("expunge:request")?;
    if !matches!(
        body.target_type.as_str(),
        "ip" | "email" | "download_history" | "all_pii"
    ) {
        return Err(ApiError(ObolError::Validation("invalid target_type".into())));
    }
    let rec = state
        .store
        .create_expunge_request(viewer.user.id, &body.target_type, body.reason.trim())
        .await
        .map_err(ApiError)?;
    Ok(created_json(rec))
}

pub async fn my_privacy_data(
    State(state): State<AppState>,
    viewer: AuthViewer,
) -> Result<Response, ApiError> {
    let history = state
        .store
        .list_ip_history(viewer.user.id)
        .await
        .map_err(ApiError)?;
    let decrypted_ips: Vec<_> = history
        .into_iter()
        .map(|h| {
            let ip = match state
                .keyring
                .db_decrypt(&format!("ip_history:{}", viewer.user.id), &h.ip_enc)
            {
                Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                Err(ObolError::DbKeyLocked) => "[Encrypted]".into(),
                Err(_) => "[Unavailable]".into(),
            };
            serde_json::json!({
                "id": h.id,
                "ip": ip,
                "seen_at": h.seen_at,
                "expires_at": h.expires_at
            })
        })
        .collect();
    Ok(ok_json(serde_json::json!({ "ip_history": decrypted_ips })))
}

#[derive(Deserialize)]
pub struct ResolveExpungePayload {
    pub approve: bool,
}

pub async fn resolve_expunge(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(req_id): Path<i64>,
    Json(body): Json<ResolveExpungePayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("users:mod")?;
    let rec = state
        .store
        .resolve_expunge_request(req_id, body.approve, viewer.user.id)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(rec))
}

#[derive(Deserialize)]
pub struct ModerateUserPayload {
    pub new_class_id: Option<i16>,
    pub enabled: Option<bool>,
    pub title_bbcode: Option<String>,
    pub reason: String,
}

pub async fn moderate_user(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(target_id): Path<i64>,
    Json(body): Json<ModerateUserPayload>,
) -> Result<Response, ApiError> {
    let target = state
        .store
        .find_user_by_id(target_id)
        .await
        .map_err(ApiError)?
        .ok_or_else(|| ApiError(ObolError::NotFound("target user".into())))?;
    let target_class = state
        .store
        .class_by_id(target.primary_class_id)
        .await
        .map_err(ApiError)?;

    let requested_rank = match body.new_class_id {
        Some(cid) => Some(state.store.class_by_id(cid).await.map_err(ApiError)?.rank_level),
        None => None,
    };

    viewer
        .actor
        .require_moderate_target("users:mod", target.id, target_class.rank_level, requested_rank)
        .map_err(ApiError)?;

    let updated = state
        .store
        .moderate_user(
            target_id,
            body.new_class_id,
            body.enabled,
            body.title_bbcode,
            body.reason.trim(),
            viewer.user.id,
        )
        .await
        .map_err(ApiError)?;

    Ok(ok_json(serde_json::json!({
        "id": updated.id,
        "class_id": updated.primary_class_id,
        "enabled": updated.enabled,
        "title_bbcode": updated.title_bbcode
    })))
}

#[derive(Deserialize)]
pub struct CreateReportPayload {
    pub torrent_id: i64,
    pub report_type: String,
    pub comment: String,
}

pub async fn create_report(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreateReportPayload>,
) -> Result<Response, ApiError> {
    let rep = state
        .store
        .create_report(viewer.user.id, body.torrent_id, &body.report_type, &body.comment)
        .await
        .map_err(ApiError)?;
    Ok(created_json(rep))
}

#[derive(Deserialize)]
pub struct UnlockDbKeyPayload {
    pub db_key: String,
}

/// Protected strictly by OBOL_ADMIN_UNLOCK_TOKEN bearer header so DB_KEY never resides on disk or public endpoints.
pub async fn unlock_db_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UnlockDbKeyPayload>,
) -> Result<Response, ApiError> {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq_str(provided, &state.config.secrets.admin_unlock_token) {
        return Err(ApiError(ObolError::Forbidden("invalid admin unlock token".into())));
    }
    let fp = state.keyring.unlock_db_key(&body.db_key).map_err(ApiError)?;
    Ok(ok_json(serde_json::json!({
        "unlocked": true,
        "fingerprint": fp
    })))
}

pub async fn db_key_status(State(state): State<AppState>, viewer: AuthViewer) -> Result<Response, ApiError> {
    viewer.require_cap("site:debug")?;
    Ok(ok_json(serde_json::json!({
        "unlocked": state.keyring.is_db_unlocked()
    })))
}

pub async fn purge_retention(
    State(state): State<AppState>,
    viewer: AuthViewer,
) -> Result<Response, ApiError> {
    viewer.require_cap("*")?;
    let summary = state
        .store
        .purge_expired_pii(Utc::now())
        .await
        .map_err(ApiError)?;
    Ok(ok_json(summary))
}
