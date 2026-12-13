use crate::middleware::ApiError;
use crate::state::AppState;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use obol_core::ObolError;
use obol_tracker::{AnnounceEvent, AnnounceRequest};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;

pub async fn announce_with_path(
    State(state): State<AppState>,
    Path(passkey): Path<String>,
    headers: HeaderMap,
    RawQuery(raw_qs): RawQuery,
) -> Response {
    handle_announce_inner(&state, Some(&passkey), &headers, raw_qs.as_deref().unwrap_or("")).await
}

pub async fn announce_with_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_qs): RawQuery,
) -> Response {
    handle_announce_inner(&state, None, &headers, raw_qs.as_deref().unwrap_or("")).await
}

async fn handle_announce_inner(
    state: &AppState,
    path_passkey: Option<&str>,
    headers: &HeaderMap,
    raw_qs: &str,
) -> Response {
    state
        .metrics
        .tracker_announces
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let params = parse_raw_query(raw_qs);
    let passkey = match path_passkey {
        Some(pk) => pk.to_string(),
        None => query_str(&params, "passkey").unwrap_or_default(),
    };
    let Some(ih_vec) = query_20_bytes(&params, "info_hash") else {
        return bencode_resp(obol_tracker::TrackerError::Failure("Invalid info_hash".into()).to_bencode());
    };
    let Some(pid_vec) = query_20_bytes(&params, "peer_id") else {
        return bencode_resp(obol_tracker::TrackerError::Failure("Invalid peer_id".into()).to_bencode());
    };
    let Some(port) = query_str(&params, "port").and_then(|s| s.parse::<u16>().ok()) else {
        return bencode_resp(obol_tracker::TrackerError::Failure("Invalid port".into()).to_bencode());
    };
    let uploaded = query_str(&params, "uploaded").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let downloaded = query_str(&params, "downloaded").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let left = query_str(&params, "left").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let event_str = query_str(&params, "event");
    let numwant = query_str(&params, "numwant").and_then(|s| s.parse::<usize>().ok()).unwrap_or(50);
    let compact = query_str(&params, "compact").and_then(|s| s.parse::<u8>().ok()).unwrap_or(1) != 0;

    let ip: IpAddr = headers
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| "127.0.0.1".parse().unwrap());

    let req = AnnounceRequest {
        passkey_hmac: state.keyring.blind_hmac("passkey", &passkey),
        infohash: ih_vec,
        peer_id: pid_vec,
        ip,
        port,
        uploaded,
        downloaded,
        left,
        event: AnnounceEvent::parse(event_str.as_deref()),
        numwant,
        compact,
    };

    match state.tracker.handle_announce(req, Utc::now()) {
        Ok(bytes) => bencode_resp(bytes),
        Err(err) => bencode_resp(err.to_bencode()),
    }
}

pub async fn scrape_with_path(
    State(state): State<AppState>,
    Path(passkey): Path<String>,
    RawQuery(raw_qs): RawQuery,
) -> Response {
    let params = parse_raw_query(raw_qs.as_deref().unwrap_or(""));
    let Some(ih) = query_20_bytes(&params, "info_hash") else {
        return bencode_resp(obol_tracker::TrackerError::Failure("Invalid info_hash".into()).to_bencode());
    };
    let hmac = state.keyring.blind_hmac("passkey", &passkey);
    match state.tracker.handle_scrape(&hmac, &[ih]) {
        Ok(bytes) => bencode_resp(bytes),
        Err(err) => bencode_resp(err.to_bencode()),
    }
}

fn bencode_resp(bytes: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    (StatusCode::OK, headers, bytes).into_response()
}

/// Percent-decode arbitrary raw bytes (BitTorrent `info_hash` / `peer_id` are binary and need not be valid UTF-8).
fn percent_decode_bytes(raw: &str) -> Option<Vec<u8>> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() {
                    return None;
                }
                let hex_str = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
                let val = u8::from_str_radix(hex_str, 16).ok()?;
                out.push(val);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    Some(out)
}

fn parse_raw_query(raw_qs: &str) -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    for pair in raw_qs.split('&').filter(|s| !s.is_empty()) {
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Some(k_bytes), Some(v_bytes)) = (percent_decode_bytes(k_raw), percent_decode_bytes(v_raw)) {
            if let Ok(k) = String::from_utf8(k_bytes) {
                map.insert(k, v_bytes);
            }
        }
    }
    map
}

fn query_str(params: &HashMap<String, Vec<u8>>, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(|s| s.to_string())
}

fn query_20_bytes(params: &HashMap<String, Vec<u8>>, key: &str) -> Option<[u8; 20]> {
    let raw = params.get(key)?;
    parse_20_bytes_raw(raw).ok()
}

fn parse_20_bytes_raw(raw: &[u8]) -> Result<[u8; 20], ()> {
    if raw.len() == 20 {
        let mut arr = [0u8; 20];
        arr.copy_from_slice(raw);
        return Ok(arr);
    }
    if raw.len() == 40 {
        let decoded = hex::decode(raw).map_err(|_| ())?;
        if decoded.len() == 20 {
            let mut arr = [0u8; 20];
            arr.copy_from_slice(&decoded);
            return Ok(arr);
        }
    }
    Err(())
}

#[derive(Deserialize)]
pub struct ImageProxyQuery {
    pub bucket: String,
    pub w: u16,
    pub h: u16,
    pub sig: String,
    pub url: String,
}

pub async fn image_proxy(
    State(state): State<AppState>,
    Query(q): Query<ImageProxyQuery>,
) -> Result<Response, ApiError> {
    if !state
        .keyring
        .verify_image_proxy(&q.bucket, q.w, q.h, &q.url, &q.sig)
    {
        return Err(ApiError(ObolError::Forbidden("invalid image proxy signature".into())));
    }
    let img = state
        .sandbox
        .proxy_image(&q.url, q.w, q.h)
        .await
        .map_err(ApiError)?;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&img.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok((StatusCode::OK, headers, img.bytes).into_response())
}

pub async fn healthz(State(state): State<AppState>) -> Response {
    let body = serde_json::json!({
        "status": "ok",
        "db_key_unlocked": state.keyring.is_db_unlocked(),
        "active_peers": state.tracker.total_active_peers(),
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

pub async fn metrics(State(state): State<AppState>) -> Response {
    use std::sync::atomic::Ordering;
    let body = format!(
        "obol_http_requests_total {}\nobol_tracker_announces_total {}\nobol_torrent_downloads_total {}\nobol_active_peers {}\n",
        state.metrics.requests_total.load(Ordering::Relaxed),
        state.metrics.tracker_announces.load(Ordering::Relaxed),
        state.metrics.torrent_downloads.load(Ordering::Relaxed),
        state.tracker.total_active_peers(),
    );
    (StatusCode::OK, body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_query_decodes_non_utf8_binary_infohash_and_hex() {
        let qs = "info_hash=%4e%5f%e8%26%58%2d%31%d4%fa%2f%09%6b%27%83%3f%14%5b%76%49%f3&peer_id=-OB0001-123456789012&port=51413";
        let params = parse_raw_query(qs);
        let ih = query_20_bytes(&params, "info_hash").expect("binary infohash");
        assert_eq!(hex::encode(ih), "4e5fe826582d31d4fa2f096b27833f145b7649f3");
        let pid = query_20_bytes(&params, "peer_id").expect("ascii peer_id");
        assert_eq!(&pid, b"-OB0001-123456789012");

        let hex_params = parse_raw_query("info_hash=4e5fe826582d31d4fa2f096b27833f145b7649f3");
        assert_eq!(query_20_bytes(&hex_params, "info_hash"), Some(ih));
    }
}
