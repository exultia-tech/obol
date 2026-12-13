use crate::middleware::{created_json, ok_json, ApiError, AuthViewer};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::Json;
use obol_core::bbcode::render_safe_bbcode;
use obol_core::ObolError;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct ListQuery {
    pub q: Option<String>,
}

pub async fn portal_home(State(state): State<AppState>) -> Result<Response, ApiError> {
    let mut summary = state.store.portal_summary().await.map_err(ApiError)?;
    let mut out = serde_json::to_value(&summary).unwrap_or_default();
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "active_peers".into(),
            serde_json::json!(state.tracker.total_active_peers()),
        );
    }
    let _ = &mut summary;
    Ok(ok_json(out))
}

pub async fn list_requests(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Query(query): Query<ListQuery>,
) -> Result<Response, ApiError> {
    viewer.require_cap("requests:read")?;
    let list = state
        .store
        .list_requests(query.q.as_deref().unwrap_or(""))
        .await
        .map_err(ApiError)?;
    Ok(ok_json(list))
}

pub async fn list_collages(
    State(state): State<AppState>,
    _viewer: AuthViewer,
) -> Result<Response, ApiError> {
    let list = state.store.list_collages().await.map_err(ApiError)?;
    Ok(ok_json(list))
}

pub async fn list_threads(
    State(state): State<AppState>,
    viewer: AuthViewer,
) -> Result<Response, ApiError> {
    viewer.require_cap("forums:read")?;
    let list = state
        .store
        .list_forum_threads(viewer.actor.rank_level)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(list))
}

#[derive(Deserialize)]
pub struct VotePollPayload {
    pub answer_index: usize,
}

pub async fn vote_poll(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(thread_id): Path<i64>,
    Json(body): Json<VotePollPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("forums:post")?;
    let view = state
        .store
        .vote_poll(thread_id, viewer.user.id, body.answer_index)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(view))
}

#[derive(Deserialize)]
pub struct CreateRequestPayload {
    pub category: String,
    pub title: String,
    pub release_year: Option<i16>,
    pub description_bbcode: String,
    pub bounty_bytes: i64,
}

pub async fn create_request(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreateRequestPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("requests:create")?;
    let req = state
        .store
        .create_request(
            viewer.user.id,
            &body.category,
            body.title.trim(),
            body.release_year,
            &body.description_bbcode,
            body.bounty_bytes,
        )
        .await
        .map_err(ApiError)?;
    Ok(created_json(req))
}

#[derive(Deserialize)]
pub struct VoteRequestPayload {
    pub bounty_bytes: i64,
}

pub async fn vote_request(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(request_id): Path<i64>,
    Json(body): Json<VoteRequestPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("requests:vote")?;
    let req = state
        .store
        .vote_request(request_id, viewer.user.id, body.bounty_bytes)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(req))
}

/// Remove only the bounty vote row(s), keeping the `requests` row intact!
pub async fn remove_request_bounty(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path((request_id, user_id)): Path<(i64, i64)>,
) -> Result<Response, ApiError> {
    viewer.require_cap("requests:manage")?;
    let removed = state
        .store
        .remove_request_bounty(request_id, user_id, viewer.user.id)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(serde_json::json!({
        "request_id": request_id,
        "user_id": user_id,
        "removed_bounty_bytes": removed
    })))
}

pub async fn get_request(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(request_id): Path<i64>,
) -> Result<Response, ApiError> {
    viewer.require_cap("requests:read")?;
    let req = state
        .store
        .find_request(request_id)
        .await
        .map_err(ApiError)?
        .ok_or_else(|| ApiError(ObolError::NotFound("request".into())))?;
    let rendered = render_safe_bbcode(&req.description_bbcode, Some(&state.keyring), "");
    Ok(ok_json(serde_json::json!({
        "request": req,
        "description_html": rendered
    })))
}

#[derive(Deserialize)]
pub struct CreateCollagePayload {
    pub category: String,
    pub name: String,
    pub description_bbcode: String,
}

pub async fn create_collage(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreateCollagePayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("collages:create")?;
    let c = state
        .store
        .create_collage(viewer.user.id, &body.category, body.name.trim(), &body.description_bbcode)
        .await
        .map_err(ApiError)?;
    Ok(created_json(c))
}

#[derive(Deserialize)]
pub struct BookmarkPayload {
    pub object_type: String,
    pub object_id: i64,
    pub bookmarked: bool,
}

pub async fn toggle_bookmark(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<BookmarkPayload>,
) -> Result<Response, ApiError> {
    if !matches!(body.object_type.as_str(), "tgroup" | "artist" | "collage" | "request") {
        return Err(ApiError(ObolError::Validation("invalid bookmark object_type".into())));
    }
    state
        .store
        .toggle_bookmark(viewer.user.id, &body.object_type, body.object_id, body.bookmarked)
        .await
        .map_err(ApiError)?;
    let list = state
        .store
        .list_bookmarks(viewer.user.id, &body.object_type)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(serde_json::json!({ "bookmarks": list })))
}

#[derive(Deserialize)]
pub struct CreateThreadPayload {
    pub forum_id: i16,
    pub title: String,
    pub body_bbcode: String,
    pub min_read_rank: Option<i16>,
}

pub async fn create_thread(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<CreateThreadPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("forums:post")?;
    let min_read = body.min_read_rank.unwrap_or(100);
    if min_read > viewer.actor.rank_level && !viewer.actor.is_staff {
        return Err(ApiError(ObolError::Forbidden("insufficient rank for forum".into())));
    }
    let (t, p) = state
        .store
        .create_forum_thread(body.forum_id, viewer.user.id, body.title.trim(), &body.body_bbcode, min_read)
        .await
        .map_err(ApiError)?;
    Ok(created_json(serde_json::json!({ "thread": t, "first_post": p })))
}

pub async fn get_thread(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(thread_id): Path<i64>,
) -> Result<Response, ApiError> {
    viewer.require_scope_if_token("forums:read")?;
    viewer.require_cap("forums:read")?;
    let Some((t, posts)) = state.store.find_forum_thread(thread_id).await.map_err(ApiError)? else {
        return Err(ApiError(ObolError::NotFound("thread".into())));
    };
    if viewer.actor.rank_level < t.min_read_rank {
        return Err(ApiError(ObolError::Forbidden(
            "insufficient userclass rank to read this forum thread".into(),
        )));
    }
    let rendered_posts: Vec<_> = posts
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "author_id": p.author_id,
                "body_html": render_safe_bbcode(&p.body_bbcode, Some(&state.keyring), ""),
                "created_at": p.created_at
            })
        })
        .collect();
    Ok(ok_json(serde_json::json!({
        "thread": t,
        "posts": rendered_posts
    })))
}

#[derive(Deserialize)]
pub struct CreatePollPayload {
    pub question: String,
    pub answers: Vec<String>,
}

pub async fn create_poll(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(thread_id): Path<i64>,
    Json(body): Json<CreatePollPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("forums:moderate")?;
    let poll = state
        .store
        .create_poll(thread_id, &body.question, body.answers)
        .await
        .map_err(ApiError)?;
    Ok(created_json(poll))
}

pub async fn remove_poll_answer(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path((thread_id, answer_index)): Path<(i64, usize)>,
) -> Result<Response, ApiError> {
    viewer.require_cap("forums:moderate")?;
    let poll = state
        .store
        .remove_poll_answer(thread_id, answer_index)
        .await
        .map_err(ApiError)?;
    Ok(ok_json(poll))
}

#[derive(Deserialize)]
pub struct SendPmPayload {
    pub recipient_id: i64,
    pub subject: String,
    pub body: String,
}

pub async fn send_pm(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Json(body): Json<SendPmPayload>,
) -> Result<Response, ApiError> {
    viewer.require_cap("pm:send")?;
    let enc = state
        .keyring
        .db_encrypt("pm_messages.body", body.body.as_bytes())
        .map_err(ApiError)?;
    let (cid, msg) = state
        .store
        .send_pm(viewer.user.id, body.recipient_id, body.subject.trim(), enc)
        .await
        .map_err(ApiError)?;
    Ok(created_json(serde_json::json!({
        "conversation_id": cid,
        "message_id": msg.id
    })))
}

pub async fn read_pm_conversation(
    State(state): State<AppState>,
    viewer: AuthViewer,
    Path(conversation_id): Path<i64>,
) -> Result<Response, ApiError> {
    let msgs = state
        .store
        .list_pm_messages(conversation_id, viewer.user.id)
        .await
        .map_err(ApiError)?;
    let mut out = Vec::with_capacity(msgs.len());
    for m in msgs {
        let plain = match state.keyring.db_decrypt("pm_messages.body", &m.body_enc) {
            Ok(b) => String::from_utf8_lossy(&b).to_string(),
            Err(ObolError::DbKeyLocked) => "[Encrypted - DB_KEY locked]".into(),
            Err(e) => return Err(ApiError(e)),
        };
        out.push(serde_json::json!({
            "id": m.id,
            "sender_id": m.sender_id,
            "body_html": render_safe_bbcode(&plain, Some(&state.keyring), ""),
            "created_at": m.created_at
        }));
    }
    Ok(ok_json(out))
}
