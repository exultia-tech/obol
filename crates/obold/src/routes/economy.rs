use crate::middleware::{created_json, ok_json, ApiError, AuthViewer};
use crate::state::AppState;
use axum::extract::State;
use axum::response::Response;
use axum::Json;
use obol_core::ObolError;
use serde::Deserialize;

pub async fn list_bonus_items(
    State(state): State<AppState>,
    _viewer: AuthViewer,
) -> Result<Response, ApiError> {
    let items = state.store.list_bonus_items().await.map_err(ApiError)?;
    Ok(ok_json(items))
}

#[derive(Deserialize)]
pub struct PurchaseBonusPayload {
    pub slug: String,
}

pub async fn purchase_bonus_item(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<PurchaseBonusPayload>,
) -> Result<Response, ApiError> {
    let updated = state
        .store
        .purchase_bonus_item(viewer.user.id, body.slug.trim())
        .await
        .map_err(ApiError)?;
    Ok(ok_json(serde_json::json!({
        "bonus_points": updated.bonus_points,
        "fl_tokens": updated.fl_tokens,
        "invites": updated.invites
    })))
}

#[derive(Deserialize)]
pub struct CreditDonationPayload {
    pub user_id: i64,
    pub chain: String,
    pub txid: String,
    pub amount_native: String,
    pub fx_eur_rate: f64,
}

/// TxID-deduplicated crypto donation processor with validated FX rate > 0.
pub async fn credit_donation(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreditDonationPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("*")?;
    if !matches!(body.chain.as_str(), "btc" | "xmr" | "manual") {
        return Err(ApiError(ObolError::Validation("unsupported donation chain".into())));
    }
    if body.txid.trim().len() < 8 {
        return Err(ApiError(ObolError::Validation("txid required".into())));
    }
    if !body.fx_eur_rate.is_finite() || body.fx_eur_rate <= 0.0 {
        return Err(ApiError(ObolError::Validation("fx_eur_rate must be > 0".into())));
    }
    let native_val: f64 = body
        .amount_native
        .trim()
        .parse()
        .map_err(|_| ApiError(ObolError::Validation("invalid amount_native".into())))?;
    if native_val <= 0.0 {
        return Err(ApiError(ObolError::Validation("amount_native must be > 0".into())));
    }
    let eur = (native_val * body.fx_eur_rate * 100.0).round() / 100.0;
    let rec = state
        .store
        .credit_donation(body.user_id, &body.chain, body.txid.trim(), body.amount_native.trim(), eur)
        .await
        .map_err(ApiError)?;
    Ok(created_json(rec))
}
