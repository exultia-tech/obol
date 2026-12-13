use crate::middleware::{created_json, extract_client_ip, ok_json, redact_sensitive_json, ApiError, AuthMechanism, AuthViewer};
use crate::state::AppState;
use crate::store::SessionRecord;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use obol_core::auth::{evaluate_login, generate_totp_secret, hash_password, LoginDecision, MfaCheckInput};
use obol_core::crypto::{random_bytes, random_token_hex, sha256_bytes};
use obol_core::ObolError;
use obol_tracker::PasskeyAccount;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct RegisterPayload {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct UserPublicView {
    pub id: i64,
    pub username: String,
    pub class_id: i16,
    pub uploaded_bytes: i64,
    pub downloaded_bytes: i64,
    pub bonus_points: f64,
    pub fl_tokens: i32,
    pub donor_rank: i16,
}

pub async fn register(
    State(state): State<AppState>,
    Json(body): Json<RegisterPayload>,
) -> Result<Response, ApiError> {
    if body.username.trim().len() < 3 || body.username.trim().len() > 24 {
        return Err(ApiError(ObolError::Validation("username must be 3..24 chars".into())));
    }
    if !body.email.contains('@') {
        return Err(ApiError(ObolError::Validation("invalid email".into())));
    }

    let email_canon = body.email.trim().to_ascii_lowercase();
    let email_enc = state
        .keyring
        .db_encrypt(&format!("users.email:{email_canon}"), email_canon.as_bytes())
        .map_err(ApiError)?;
    let email_hmac = state.keyring.blind_hmac("email", &email_canon);
    let pw_hash = hash_password(&body.password, &state.config.secrets.password_pepper).map_err(ApiError)?;

    let raw_passkey = random_token_hex(16);
    let passkey_enc = state
        .keyring
        .db_encrypt("users.passkey", raw_passkey.as_bytes())
        .map_err(ApiError)?;
    let passkey_hmac = state.keyring.blind_hmac("passkey", &raw_passkey);

    let user = state
        .store
        .create_user(
            body.username.trim(),
            email_enc,
            email_hmac,
            pw_hash,
            passkey_enc,
            passkey_hmac.clone(),
        )
        .await
        .map_err(ApiError)?;

    state.tracker.upsert_passkey(
        passkey_hmac,
        PasskeyAccount {
            user_id: user.id,
            enabled: user.enabled,
            can_leech: user.can_leech,
        },
    );

    Ok(created_json(UserPublicView {
        id: user.id,
        username: user.username,
        class_id: user.primary_class_id,
        uploaded_bytes: user.uploaded_bytes,
        downloaded_bytes: user.downloaded_bytes,
        bonus_points: user.bonus_points,
        fl_tokens: user.fl_tokens,
        donor_rank: user.donor_rank,
    }))
}

#[derive(Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
    pub mfa_code: Option<String>,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub user_id: i64,
    pub username: String,
    pub csrf_token: String,
    pub requires_asn_challenge: bool,
}

pub async fn login(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Result<Response, ApiError> {
    let (parts, body_bytes) = req.into_parts();
    let client_ip = extract_client_ip(&parts);
    let bytes = axum::body::to_bytes(body_bytes, 64 * 1024)
        .await
        .map_err(|_| ApiError(ObolError::Validation("invalid request body".into())))?;
    let payload: LoginPayload = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError(ObolError::Validation("invalid json payload".into())))?;

    let ip_banned = state.store.is_ip_banned(&client_ip).await.map_err(ApiError)?;
    let ip_hmac = state.keyring.blind_hmac("ip", &client_ip);
    let mut watch = state.store.get_login_watch(&ip_hmac).await.map_err(ApiError)?;
    let now = Utc::now();

    let Some(user) = state.store.find_user_by_username(payload.username.trim()).await.map_err(ApiError)? else {
        watch.record_failure(now);
        state.store.save_login_watch(&ip_hmac, None, &watch).await.map_err(ApiError)?;
        return Err(ApiError(ObolError::Auth("invalid credentials".into())));
    };

    let totp_secret = match &user.totp_secret_enc {
        Some(blob) => Some(
            String::from_utf8(
                state
                    .keyring
                    .db_decrypt(&format!("users.totp:{}", user.id), blob)
                    .map_err(ApiError)?,
            )
            .map_err(|_| ApiError(ObolError::Crypto("invalid totp utf8".into())))?,
        ),
        None => None,
    };

    let (asn_known, _asn) = state.store.is_asn_known(user.id, &client_ip).await.map_err(ApiError)?;

    let decision = match evaluate_login(
        now,
        &watch,
        ip_banned,
        &payload.password,
        &state.config.secrets.password_pepper,
        &user.password_hash,
        user.enabled,
        user.locked_reason.is_some(),
        &user.username,
        MfaCheckInput {
            totp_secret_base32: totp_secret.as_deref(),
            recovery_hashes: &user.recovery_hashes,
        },
        payload.mfa_code.as_deref(),
        asn_known,
        state.config.enforce_asn_check,
    ) {
        Ok(d) => d,
        Err(e) => {
            watch.record_failure(now);
            state
                .store
                .save_login_watch(&ip_hmac, Some(user.id), &watch)
                .await
                .map_err(ApiError)?;
            // Record redacted error metadata (never logging password/mfa_code)
            let _ = state
                .store
                .record_redacted_error(
                    "POST",
                    "/api/v1/auth/login",
                    401,
                    &e.to_string(),
                    redact_sensitive_json(serde_json::json!({
                        "username": payload.username,
                        "password": payload.password,
                        "mfa_code": payload.mfa_code
                    })),
                )
                .await;
            return Err(ApiError(e));
        }
    };

    watch.clear_on_success();
    state
        .store
        .save_login_watch(&ip_hmac, Some(user.id), &watch)
        .await
        .map_err(ApiError)?;

    let LoginDecision::Success {
        consumed_recovery_index,
        requires_asn_challenge,
    } = decision;

    if let Some(idx) = consumed_recovery_index {
        state.store.consume_recovery_hash(user.id, idx).await.map_err(ApiError)?;
    }

    if !user.disable_ip_history && state.keyring.is_db_unlocked() {
        let ip_enc = state
            .keyring
            .db_encrypt(&format!("ip_history:{}", user.id), client_ip.as_bytes())
            .map_err(ApiError)?;
        state
            .store
            .record_ip_history(user.id, ip_enc, ip_hmac.clone())
            .await
            .map_err(ApiError)?;
    }

    let raw_session = random_token_hex(32);
    let session_hash = sha256_bytes(raw_session.as_bytes());
    let csrf_secret = random_bytes(32);
    let csrf_token = state.keyring.csrf_token(&csrf_secret, user.id);
    let ip_enc = if state.keyring.is_db_unlocked() {
        state
            .keyring
            .db_encrypt("session.ip", client_ip.as_bytes())
            .map_err(ApiError)?
    } else {
        vec![]
    };

    let sess_id = Uuid::new_v4();
    state
        .store
        .create_session(SessionRecord {
            id: sess_id,
            user_id: user.id,
            token_hash: session_hash,
            csrf_secret,
            ip_enc,
            ip_hmac,
            expires_at: now + Duration::days(30),
            revoked_at: None,
        })
        .await
        .map_err(ApiError)?;

    let secure_attr = if state.config.env == obol_core::EnvMode::Prod {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!("obol_session={raw_session}; Path=/; HttpOnly; SameSite=Lax{secure_attr}");
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|e| ApiError(ObolError::Crypto(e.to_string())))?,
    );

    Ok((
        StatusCode::OK,
        headers,
        Json(crate::middleware::ApiEnvelope {
            status: "ok",
            data: Some(LoginResponse {
                user_id: user.id,
                username: user.username,
                csrf_token,
                requires_asn_challenge,
            }),
            error: None,
        }),
    )
        .into_response())
}

pub async fn logout(
    State(state): State<AppState>,
    viewer: AuthViewer,
) -> Result<Response, ApiError> {
    if let AuthMechanism::Session { session_id, .. } = viewer.mechanism {
        state.store.revoke_session(session_id).await.map_err(ApiError)?;
    }
    Ok(ok_json(serde_json::json!({ "logged_out": true })))
}

#[derive(Deserialize)]
pub struct CreateApiTokenPayload {
    pub name: String,
    pub scopes: Vec<String>,
}

pub async fn create_api_token(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreateApiTokenPayload>,
) -> Result<Response, ApiError> {
    if body.name.trim().is_empty() {
        return Err(ApiError(ObolError::Validation("token name required".into())));
    }
    let raw_token = format!("obol_{}", random_token_hex(24));
    let token_hash = sha256_bytes(raw_token.as_bytes());
    let prefix = raw_token.chars().take(12).collect::<String>();
    let rec = state
        .store
        .create_api_token(viewer.user.id, body.name.trim(), token_hash, &prefix, body.scopes)
        .await
        .map_err(ApiError)?;

    Ok(created_json(serde_json::json!({
        "id": rec.id,
        "name": rec.name,
        "token": raw_token,
        "prefix": rec.token_prefix,
        "scopes": rec.scopes
    })))
}

pub async fn list_api_tokens(
    State(state): State<AppState>,
    viewer: AuthViewer,
) -> Result<Response, ApiError> {
    let tokens = state.store.list_api_tokens(viewer.user.id).await.map_err(ApiError)?;
    let list: Vec<_> = tokens
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "id": t.id,
                "name": t.name,
                "prefix": t.token_prefix,
                "scopes": t.scopes,
                "created_at": t.created_at
            })
        })
        .collect();
    Ok(ok_json(list))
}

pub async fn revoke_api_token(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(token_id): Path<i64>,
) -> Result<Response, ApiError> {
    let removed = state
        .store
        .revoke_api_token(viewer.user.id, token_id)
        .await
        .map_err(ApiError)?;
    if !removed {
        return Err(ApiError(ObolError::NotFound("api token".into())));
    }
    Ok(ok_json(serde_json::json!({ "revoked": token_id })))
}

#[derive(Deserialize)]
pub struct EnableMfaPayload {
    pub password: String,
    pub recovery_codes: Option<Vec<String>>,
}

pub async fn enable_mfa(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<EnableMfaPayload>,
) -> Result<Response, ApiError> {
    if !obol_core::auth::verify_password(
        &body.password,
        &state.config.secrets.password_pepper,
        &viewer.user.password_hash,
    ) {
        return Err(ApiError(ObolError::Auth("password verification failed".into())));
    }
    let secret = generate_totp_secret();
    let enc = state
        .keyring
        .db_encrypt(&format!("users.totp:{}", viewer.user.id), secret.as_bytes())
        .map_err(ApiError)?;
    let rec_codes = body.recovery_codes.unwrap_or_else(|| vec![random_token_hex(8), random_token_hex(8)]);
    let rec_hashes: Vec<String> = rec_codes
        .iter()
        .map(|c| hex::encode(sha256_bytes(c.as_bytes())))
        .collect();

    state
        .store
        .set_totp(viewer.user.id, enc, rec_hashes)
        .await
        .map_err(ApiError)?;
    Ok(created_json(serde_json::json!({
        "totp_secret": secret,
        "recovery_codes": rec_codes
    })))
}

pub async fn me(viewer: AuthViewer) -> Result<Response, ApiError> {
    Ok(ok_json(UserPublicView {
        id: viewer.user.id,
        username: viewer.user.username,
        class_id: viewer.user.primary_class_id,
        uploaded_bytes: viewer.user.uploaded_bytes,
        downloaded_bytes: viewer.user.downloaded_bytes,
        bonus_points: viewer.user.bonus_points,
        fl_tokens: viewer.user.fl_tokens,
        donor_rank: viewer.user.donor_rank,
    }))
}
