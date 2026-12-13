use crate::state::AppState;
use crate::store::UserRecord;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use obol_core::crypto::sha256_bytes;
use obol_core::rbac::Actor;
use obol_core::ObolError;
use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct ApiEnvelope<T: Serialize> {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn ok_json<T: Serialize>(data: T) -> Response {
    (
        StatusCode::OK,
        Json(ApiEnvelope {
            status: "ok",
            data: Some(data),
            error: None,
        }),
    )
        .into_response()
}

pub fn created_json<T: Serialize>(data: T) -> Response {
    (
        StatusCode::CREATED,
        Json(ApiEnvelope {
            status: "ok",
            data: Some(data),
            error: None,
        }),
    )
        .into_response()
}

pub struct ApiError(pub ObolError);

impl From<ObolError> for ApiError {
    fn from(value: ObolError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let code = match &self.0 {
            ObolError::Validation(_) => StatusCode::BAD_REQUEST,
            ObolError::Auth(_) => StatusCode::UNAUTHORIZED,
            ObolError::RateLocked(_) => StatusCode::TOO_MANY_REQUESTS,
            ObolError::Forbidden(_) => StatusCode::FORBIDDEN,
            ObolError::NotFound(_) => StatusCode::NOT_FOUND,
            ObolError::Conflict(_) => StatusCode::CONFLICT,
            ObolError::DbKeyLocked => StatusCode::SERVICE_UNAVAILABLE,
            ObolError::Config(_) | ObolError::Crypto(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            code,
            Json(ApiEnvelope::<Value> {
                status: "error",
                data: None,
                error: Some(self.0.to_string()),
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMechanism {
    Session { session_id: Uuid, csrf_secret: Vec<u8> },
    BearerToken { token_id: i64, scopes: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct AuthViewer {
    pub user: UserRecord,
    pub actor: Actor,
    pub mechanism: AuthMechanism,
    pub client_ip: String,
}

impl AuthViewer {
    pub fn require_scope_if_token(&self, required_scope: &str) -> Result<(), ApiError> {
        if let AuthMechanism::BearerToken { scopes, .. } = &self.mechanism {
            if !scopes.iter().any(|s| s == "*" || s == required_scope) {
                return Err(ApiError(ObolError::Forbidden(format!(
                    "API token missing scope '{required_scope}'"
                ))));
            }
        }
        Ok(())
    }

    pub fn require_cap(&self, cap: &str) -> Result<(), ApiError> {
        self.actor.require(cap).map_err(ApiError)
    }
}

/// Zero-overhead policy marker checked inside `FromRequestParts` BEFORE body parsing,
/// so unauthorized tokens/capabilities return 403 immediately without parsing JSON.
pub trait EndpointPolicy: Send + Sync + 'static {
    const SCOPE: &'static str;
    const CAP: &'static str;
}

pub struct ScopedAuth<P: EndpointPolicy>(pub AuthViewer, pub std::marker::PhantomData<P>);

impl<P: EndpointPolicy> FromRequestParts<AppState> for ScopedAuth<P> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let viewer = AuthViewer::from_request_parts(parts, state).await?;
        viewer.require_scope_if_token(P::SCOPE)?;
        viewer.require_cap(P::CAP)?;
        Ok(Self(viewer, std::marker::PhantomData))
    }
}

impl FromRequestParts<AppState> for AuthViewer {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        state.metrics.inc_requests();
        let client_ip = extract_client_ip(parts);

        // Enforce IP ban uniformly across ALL auth mechanisms (including active sessions and API tokens).
        if state.store.is_ip_banned(&client_ip).await.map_err(ApiError)? {
            return Err(ApiError(ObolError::Forbidden("IP address is banned".into())));
        }

        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok());

        let (user_id, mechanism) = if let Some(auth_val) = auth_header {
            let raw = auth_val
                .strip_prefix("Bearer ")
                .or_else(|| auth_val.strip_prefix("token "))
                .ok_or_else(|| ApiError(ObolError::Auth("invalid Authorization scheme".into())))?
                .trim();
            if raw.is_empty() {
                return Err(ApiError(ObolError::Auth("empty API token".into())));
            }
            let hash = sha256_bytes(raw.as_bytes());
            let tok = state
                .store
                .find_api_token_by_hash(&hash)
                .await
                .map_err(ApiError)?
                .ok_or_else(|| ApiError(ObolError::Auth("invalid API token".into())))?;
            (
                tok.user_id,
                AuthMechanism::BearerToken {
                    token_id: tok.id,
                    scopes: tok.scopes,
                },
            )
        } else if let Some(raw_cookie) = extract_cookie(parts, "obol_session") {
            let hash = sha256_bytes(raw_cookie.as_bytes());
            let sess = state
                .store
                .find_session_by_token_hash(&hash)
                .await
                .map_err(ApiError)?
                .ok_or_else(|| ApiError(ObolError::Auth("session expired or invalid".into())))?;

            // Mandatory CSRF check for ALL state-changing cookie-authenticated requests!
            if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
                let csrf = parts
                    .headers
                    .get("x-csrf-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !state
                    .keyring
                    .verify_csrf_token(&sess.csrf_secret, sess.user_id, csrf)
                {
                    return Err(ApiError(ObolError::Forbidden("invalid or missing X-CSRF-Token".into())));
                }
            }

            (
                sess.user_id,
                AuthMechanism::Session {
                    session_id: sess.id,
                    csrf_secret: sess.csrf_secret,
                },
            )
        } else {
            return Err(ApiError(ObolError::Auth("authentication required".into())));
        };

        let user = state
            .store
            .find_user_by_id(user_id)
            .await
            .map_err(ApiError)?
            .ok_or_else(|| ApiError(ObolError::Auth("user not found".into())))?;

        if !user.enabled || user.locked_reason.is_some() {
            return Err(ApiError(ObolError::Forbidden("account disabled or locked".into())));
        }

        let class = state
            .store
            .class_by_id(user.primary_class_id)
            .await
            .map_err(ApiError)?;
        let mut caps = class.capabilities.clone();
        caps.extend(user.custom_capabilities.clone());

        let actor = Actor {
            user_id: user.id,
            rank_level: class.rank_level,
            is_staff: class.is_staff,
            capabilities: caps,
        };

        Ok(AuthViewer {
            user,
            actor,
            mechanism,
            client_ip,
        })
    }
}

pub fn extract_client_ip(parts: &Parts) -> String {
    parts
        .headers
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or("127.0.0.1")
        .to_string()
}

fn extract_cookie(parts: &Parts, name: &str) -> Option<String> {
    let raw = parts.headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut kv = pair.trim().splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            if k.trim() == name && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Strip secrets/credentials before persisting any request metadata into `error_logs`.
pub fn redact_sensitive_json(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if lower.contains("password")
                    || lower.contains("token")
                    || lower.contains("secret")
                    || lower.contains("passkey")
                    || lower.contains("dbkey")
                    || lower.contains("db_key")
                    || lower.contains("authorization")
                    || lower.contains("cookie")
                {
                    out.insert(k, Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k, redact_sensitive_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_sensitive_json).collect()),
        other => other,
    }
}
