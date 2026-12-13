pub mod middleware;
pub mod routes;
pub mod sandbox;
pub mod state;
pub mod store;
pub mod zip_util;

use axum::routing::{delete, get, post};
use axum::Router;
use state::AppState;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use axum::http::{header, HeaderValue};

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Health & Telemetry
        .route("/healthz", get(routes::tracker::healthz))
        .route("/metrics", get(routes::tracker::metrics))
        // BitTorrent Tracker
        .route("/announce/{passkey}", get(routes::tracker::announce_with_path))
        .route("/announce", get(routes::tracker::announce_with_query))
        .route("/scrape/{passkey}", get(routes::tracker::scrape_with_path))
        // Image Proxy (HMAC-verified + sandboxed)
        .route("/api/v1/image-proxy", get(routes::tracker::image_proxy))
        // Auth & API Tokens
        .route("/api/v1/auth/register", post(routes::auth::register))
        .route("/api/v1/auth/login", post(routes::auth::login))
        .route("/api/v1/auth/logout", post(routes::auth::logout))
        .route("/api/v1/auth/me", get(routes::auth::me))
        .route("/api/v1/auth/mfa", post(routes::auth::enable_mfa))
        .route(
            "/api/v1/auth/tokens",
            get(routes::auth::list_api_tokens).post(routes::auth::create_api_token),
        )
        .route("/api/v1/auth/tokens/{id}", delete(routes::auth::revoke_api_token))
        // Torrents & Tags
        .route(
            "/api/v1/torrents",
            get(routes::torrents::search_torrents).post(routes::torrents::upload_torrent),
        )
        .route("/api/v1/torrents/groups/{id}", get(routes::torrents::get_group))
        .route("/api/v1/torrents/{id}/download", get(routes::torrents::download_torrent))
        .route("/api/v1/torrents/{id}/fl-token", post(routes::torrents::spend_fl_token))
        .route("/api/v1/torrents/collector", post(routes::torrents::download_collector_zip))
        .route("/api/v1/tags/rename", post(routes::torrents::rename_tag))
        // Community: Portal Home, Requests, Collages, Bookmarks, Forums, Encrypted PMs
        .route("/api/v1/portal/home", get(routes::community::portal_home))
        .route(
            "/api/v1/requests",
            get(routes::community::list_requests).post(routes::community::create_request),
        )
        .route("/api/v1/requests/{id}", get(routes::community::get_request))
        .route("/api/v1/requests/{id}/vote", post(routes::community::vote_request))
        .route(
            "/api/v1/requests/{id}/bounties/{user_id}",
            delete(routes::community::remove_request_bounty),
        )
        .route(
            "/api/v1/collages",
            get(routes::community::list_collages).post(routes::community::create_collage),
        )
        .route("/api/v1/bookmarks", post(routes::community::toggle_bookmark))
        .route(
            "/api/v1/forums/threads",
            get(routes::community::list_threads).post(routes::community::create_thread),
        )
        .route("/api/v1/forums/threads/{id}", get(routes::community::get_thread))
        .route("/api/v1/forums/threads/{id}/poll", post(routes::community::create_poll))
        .route(
            "/api/v1/forums/threads/{id}/poll/vote",
            post(routes::community::vote_poll),
        )
        .route(
            "/api/v1/forums/threads/{id}/poll/answers/{idx}",
            delete(routes::community::remove_poll_answer),
        )
        .route("/api/v1/pm", post(routes::community::send_pm))
        .route("/api/v1/pm/{id}", get(routes::community::read_pm_conversation))
        // Economy & Donations
        .route("/api/v1/bonus/items", get(routes::economy::list_bonus_items))
        .route("/api/v1/bonus/purchase", post(routes::economy::purchase_bonus_item))
        .route("/api/v1/donations/credit", post(routes::economy::credit_donation))
        // Privacy, Expunge, Reports, Moderation & DB_KEY Ops
        .route("/api/v1/privacy/me", get(routes::privacy_admin::my_privacy_data))
        .route("/api/v1/privacy/expunge", post(routes::privacy_admin::request_expunge))
        .route("/api/v1/admin/expunge/{id}", post(routes::privacy_admin::resolve_expunge))
        .route("/api/v1/admin/users/{id}/moderate", post(routes::privacy_admin::moderate_user))
        .route("/api/v1/reports", post(routes::privacy_admin::create_report))
        .route(
            "/admin/db-key",
            get(routes::privacy_admin::db_key_status).post(routes::privacy_admin::unlock_db_key),
        )
        .route("/api/v1/admin/retention/purge", post(routes::privacy_admin::purge_retention))
        .layer(RequestBodyLimitLayer::new(10 * 1024 * 1024))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::LocalTestSandbox;
    use crate::store::memory::InMemoryStore;
    use crate::store::ObolStore;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use obol_bencode::BValue;
    use obol_core::Config;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn setup_app() -> (Router, AppState, Arc<InMemoryStore>) {
        let store = Arc::new(InMemoryStore::new());
        let sandbox = Arc::new(LocalTestSandbox);
        let state = AppState::new(Config::for_testing(), store.clone(), sandbox);
        let router = build_router(state.clone());
        (router, state, store)
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn make_sample_torrent_b64() -> String {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BValue::Int(4096));
        info.insert(b"name".to_vec(), BValue::Bytes(b"Obol Test Release".to_vec()));
        info.insert(b"piece length".to_vec(), BValue::Int(16384));
        info.insert(b"pieces".to_vec(), BValue::Bytes(vec![0x11; 20]));
        let root = BValue::Dict(BTreeMap::from([(b"info".to_vec(), BValue::Dict(info))]));
        STANDARD.encode(root.encode())
    }

    #[tokio::test]
    async fn full_end_to_end_security_economy_and_privacy_flows() {
        let (app, state, store) = setup_app().await;

        // 1. Unlock DB_KEY must require OBOL_ADMIN_UNLOCK_TOKEN (never public!)
        let unauth_unlock = app
            .clone()
            .oneshot(
                Request::post("/admin/db-key")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"db_key":"my-super-secret-master-key"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_unlock.status(), StatusCode::FORBIDDEN);

        let ok_unlock = app
            .clone()
            .oneshot(
                Request::post("/admin/db-key")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", state.config.secrets.admin_unlock_token),
                    )
                    .body(Body::from(r#"{"db_key":"my-super-secret-master-key"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_unlock.status(), StatusCode::OK);

        // 2. Register first user (sysop) and second user (member)
        for (u, e) in [("sysop", "sysop@obol.test"), ("alice", "alice@obol.test")] {
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/auth/register")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "username": u,
                                "email": e,
                                "password": "correct horse battery staple"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }

        // 3. Failed login redacts password in error_logs
        let bad_login = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"username":"alice","password":"super-wrong-secret-pw"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(store.error_count(), 1);
        let err_meta = store.last_error_meta().unwrap();
        assert_eq!(err_meta["password"], "[REDACTED]");

        // 4. Good login for sysop + alice, grab HttpOnly cookie + CSRF token
        let mut cookies_and_csrf = Vec::new();
        for uname in ["sysop", "alice"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(format!(
                            "{{\"username\":\"{uname}\",\"password\":\"correct horse battery staple\"}}"
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let set_cookie = resp
                .headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(set_cookie.contains("HttpOnly"));
            assert!(set_cookie.contains("SameSite=Lax"));
            let cookie_kv = set_cookie.split(';').next().unwrap().to_string();
            let json = body_json(resp).await;
            let csrf = json["data"]["csrf_token"].as_str().unwrap().to_string();
            cookies_and_csrf.push((cookie_kv, csrf));
        }
        let (sysop_cookie, sysop_csrf) = cookies_and_csrf[0].clone();
        let (alice_cookie, alice_csrf) = cookies_and_csrf[1].clone();

        // 5. CSRF enforcement: POST with cookie but NO X-CSRF-Token must fail 403!
        let csrf_fail = app
            .clone()
            .oneshot(
                Request::post("/api/v1/requests")
                    .header(header::COOKIE, &alice_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"category":"datasets","title":"Need ERA5 Mirror","description_bbcode":"plz","bounty_bytes":1000}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csrf_fail.status(), StatusCode::FORBIDDEN);

        // 6. Create request + verify DELETE bounty removes ONLY bounty, NOT the request itself
        let req_create = app
            .clone()
            .oneshot(
                Request::post("/api/v1/requests")
                    .header(header::COOKIE, &alice_cookie)
                    .header("x-csrf-token", &alice_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"category":"datasets","title":"Need ERA5 Mirror","description_bbcode":"[url=javascript:alert(1)]bad[/url]","bounty_bytes":1000}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(req_create.status(), StatusCode::CREATED);
        let req_id = body_json(req_create).await["data"]["id"].as_i64().unwrap();

        // Verify BBCode XSS sanitized on read
        let req_get = app
            .clone()
            .oneshot(
                Request::get(&format!("/api/v1/requests/{req_id}"))
                    .header(header::COOKIE, &alice_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let req_html = body_json(req_get).await["data"]["description_html"].as_str().unwrap().to_string();
        assert!(!req_html.contains("href=\"javascript:"));

        // Sysop removes alice's bounty -> request MUST still exist with bounty_bytes = 0!
        let rem_bounty = app
            .clone()
            .oneshot(
                Request::delete(&format!("/api/v1/requests/{req_id}/bounties/2"))
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rem_bounty.status(), StatusCode::OK);
        let req_after = store.find_request(req_id).await.unwrap().unwrap();
        assert_eq!(req_after.bounty_bytes, 0);

        // 7. Upload torrent with log -> O(1) download -> Collector IDOR check
        let up_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/torrents")
                    .header(header::COOKIE, &alice_cookie)
                    .header("x-csrf-token", &alice_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "category": "datasets",
                            "group_name": "Charon Crossing Telemetry",
                            "release_year": 2026,
                            "tags": ["geospatial", "open-data"],
                            "media": "Mirror",
                            "format": "Parquet",
                            "encoding": "Zstd",
                            "torrent_base64": make_sample_torrent_b64(),
                            "log_base64": STANDARD.encode("OBOL-VERIFY v1.0\nChecksum: SHA-256\nStatus: VERIFIED\nVerification OK")
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_resp.status(), StatusCode::CREATED);
        let tid = body_json(up_resp).await["data"]["torrent_id"].as_i64().unwrap();

        let dl_resp = app
            .clone()
            .oneshot(
                Request::get(&format!("/api/v1/torrents/{tid}/download"))
                    .header(header::COOKIE, &alice_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), 1024 * 1024).await.unwrap();
        assert!(obol_bencode::decode(&dl_bytes).is_ok());

        // Collector targeting another steward's queue as non-staff must fail 403!
        let idor_zip = app
            .clone()
            .oneshot(
                Request::post("/api/v1/torrents/collector")
                    .header(header::COOKIE, &alice_cookie)
                    .header("x-csrf-token", &alice_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!("{{\"target_user_id\":1,\"torrent_ids\":[{tid}]}}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(idor_zip.status(), StatusCode::FORBIDDEN);

        // 8. Scoped API token + txid donation deduplication
        let tok_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/tokens")
                    .header(header::COOKIE, &alice_cookie)
                    .header("x-csrf-token", &alice_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"mirror-cli","scopes":["torrents:read"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_resp.status(), StatusCode::CREATED);
        let raw_tok = body_json(tok_resp).await["data"]["token"].as_str().unwrap().to_string();

        // Token with torrents:read can search, CANNOT upload
        let search_ok = app
            .clone()
            .oneshot(
                Request::get("/api/v1/torrents?q=Charon")
                    .header(header::AUTHORIZATION, format!("Bearer {raw_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_ok.status(), StatusCode::OK);

        let upload_forbidden = app
            .clone()
            .oneshot(
                Request::post("/api/v1/torrents")
                    .header(header::AUTHORIZATION, format!("Bearer {raw_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_forbidden.status(), StatusCode::FORBIDDEN);

        // Donation credit succeeds once, rejects duplicate txid with 409
        let don_body = r#"{"user_id":2,"chain":"xmr","txid":"deadbeef12345678","amount_native":"0.25","fx_eur_rate":160.0}"#;
        let don1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/donations/credit")
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(don_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(don1.status(), StatusCode::CREATED);
        let don2 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/donations/credit")
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(don_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(don2.status(), StatusCode::CONFLICT);

        // 9. Expunge flow clears IP history on approval
        let exp_req = app
            .clone()
            .oneshot(
                Request::post("/api/v1/privacy/expunge")
                    .header(header::COOKIE, &alice_cookie)
                    .header("x-csrf-token", &alice_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"target_type":"ip","reason":"privacy cleanup"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp_req.status(), StatusCode::CREATED);
        let exp_id = body_json(exp_req).await["data"]["id"].as_i64().unwrap();

        let exp_approve = app
            .clone()
            .oneshot(
                Request::post(&format!("/api/v1/admin/expunge/{exp_id}"))
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"approve":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp_approve.status(), StatusCode::OK);
        assert!(store.list_ip_history(2).await.unwrap().is_empty());

        // 10. Moderator (rank 800) CANNOT demote Sysop (rank 1000)
        // Promote alice to mod (class_id 5) first via sysop
        let mod_alice = app
            .clone()
            .oneshot(
                Request::post("/api/v1/admin/users/2/moderate")
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"new_class_id":5,"reason":"promote"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mod_alice.status(), StatusCode::OK);

        let demote_sysop = app
            .clone()
            .oneshot(
                Request::post("/api/v1/admin/users/1/moderate")
                    .header(header::COOKIE, &alice_cookie)
                    .header("x-csrf-token", &alice_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"new_class_id":1,"reason":"coup"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(demote_sysop.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn tracker_pm_poll_and_image_proxy_endpoints() {
        let (app, state, _store) = setup_app().await;

        // Unlock DB_KEY, register 2 users, login
        state.keyring.unlock_db_key("my-super-secret-master-key").unwrap();
        for (u, e) in [("sysop", "s@obol.test"), ("bob", "b@obol.test")] {
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/auth/register")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "username": u,
                                "email": e,
                                "password": "correct horse battery staple"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }

        let login_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"username":"sysop","password":"correct horse battery staple"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let sysop_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let sysop_csrf = body_json(login_resp).await["data"]["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();

        // 1. Encrypted PM roundtrip + graceful lock degradation
        let pm_send = app
            .clone()
            .oneshot(
                Request::post("/api/v1/pm")
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"recipient_id":2,"subject":"Secret","body":"[b]Hello Bob[/b]"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pm_send.status(), StatusCode::CREATED);
        let cid = body_json(pm_send).await["data"]["conversation_id"].as_i64().unwrap();

        let pm_read = app
            .clone()
            .oneshot(
                Request::get(&format!("/api/v1/pm/{cid}"))
                    .header(header::COOKIE, &sysop_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(body_json(pm_read).await["data"][0]["body_html"]
            .as_str()
            .unwrap()
            .contains("<strong>Hello Bob</strong>"));

        // Lock DB_KEY -> PM reads degrade cleanly to "[Encrypted - DB_KEY locked]"
        state.keyring.lock_db_key().unwrap();
        let pm_locked = app
            .clone()
            .oneshot(
                Request::get(&format!("/api/v1/pm/{cid}"))
                    .header(header::COOKIE, &sysop_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            body_json(pm_locked).await["data"][0]["body_html"].as_str().unwrap(),
            "[Encrypted - DB_KEY locked]"
        );
        state.keyring.unlock_db_key("my-super-secret-master-key").unwrap();

        // 2. Forum poll answer deletion persists properly
        let th_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/forums/threads")
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"forum_id":1,"title":"Stack Vote","body_bbcode":"Vote!"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tid = body_json(th_resp).await["data"]["thread"]["id"].as_i64().unwrap();

        app.clone()
            .oneshot(
                Request::post(&format!("/api/v1/forums/threads/{tid}/poll"))
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"question":"Primary storage engine?","answers":["SQLite","PostgreSQL"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        let del_ans = app
            .clone()
            .oneshot(
                Request::delete(&format!("/api/v1/forums/threads/{tid}/poll/answers/0"))
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_ans.status(), StatusCode::OK);
        assert_eq!(body_json(del_ans).await["data"]["answers"], serde_json::json!(["PostgreSQL"]));

        // Vote on poll & verify portal home + forum list endpoints
        let pv = app
            .clone()
            .oneshot(
                Request::post(&format!("/api/v1/forums/threads/{tid}/poll/vote"))
                    .header(header::COOKIE, &sysop_cookie)
                    .header("x-csrf-token", &sysop_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"answer_index":0}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pv.status(), StatusCode::OK);
        assert_eq!(body_json(pv).await["data"]["counts"], serde_json::json!([1]));

        let home = app
            .clone()
            .oneshot(Request::get("/api/v1/portal/home").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        assert_eq!(body_json(home).await["data"]["threads_count"], 1);

        // 3. Image proxy rejects dimension tampering and SVG payloads
        let url = "https://cdn.example.org/cover.png";
        let sig = state.keyring.sign_image_proxy("cover", 250, 250, url);
        let ok_img = app
            .clone()
            .oneshot(
                Request::get(&format!("/api/v1/image-proxy?bucket=cover&w=250&h=250&sig={sig}&url={url}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_img.status(), StatusCode::OK);
        assert_eq!(
            ok_img.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "sandbox; default-src 'none'"
        );

        let tamper_img = app
            .clone()
            .oneshot(
                Request::get(&format!("/api/v1/image-proxy?bucket=cover&w=9999&h=9999&sig={sig}&url={url}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tamper_img.status(), StatusCode::FORBIDDEN);
    }
}
