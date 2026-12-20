//! "Ask to Remote Desktop": consent-gated sessions between mutual Close Friends.
//!
//! Policy (enforced server-side, never trusted from the client):
//!  * both users must have marked each other as Close Friend (mutual, accepted friendship)
//!  * the host must be online and must explicitly accept every session, choosing
//!    `view` or `control`
//!  * the LiveKit token for the session room is short-lived and scoped: the controller
//!    can never publish media, and may send data (input events) only in `control` mode
//!  * either side can end the session at any time
use axum::{
    Json,
    extract::{Path, State},
};
use livekit_api::access_token::{AccessToken, VideoGrants};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    new_id, now,
};

/// Both directions of the friendship must be accepted and flagged close.
pub fn mutual_close(a_marks_b: Option<(bool, bool)>, b_marks_a: Option<(bool, bool)>) -> bool {
    // tuple = (accepted, close)
    matches!(
        (a_marks_b, b_marks_a),
        (Some((true, true)), Some((true, true)))
    )
}

pub async fn is_mutual_close(state: &AppState, a: &str, b: &str) -> ApiResult<bool> {
    async fn dir(state: &AppState, owner: &str, friend: &str) -> ApiResult<Option<(bool, bool)>> {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT status, close FROM friendships WHERE owner_id = ? AND friend_id = ?",
        )
        .bind(owner)
        .bind(friend)
        .fetch_optional(&state.db)
        .await?;
        Ok(row.map(|(s, c)| (s == "accepted", c != 0)))
    }
    Ok(mutual_close(
        dir(state, a, b).await?,
        dir(state, b, a).await?,
    ))
}

#[derive(Deserialize)]
pub struct RequestBody {
    host_id: String,
}

#[derive(sqlx::FromRow)]
struct Session {
    controller_id: String,
    host_id: String,
    status: String,
    mode: Option<String>,
    room: String,
}

async fn load(state: &AppState, id: &str) -> ApiResult<Session> {
    sqlx::query_as(
        "SELECT controller_id, host_id, status, mode, room FROM remote_sessions WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)
}

async fn username(state: &AppState, id: &str) -> ApiResult<String> {
    let (n,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    Ok(n)
}

async fn close_sessions(
    state: &AppState,
    rows: Vec<(String, String, String, String)>,
) -> ApiResult<()> {
    for (id, controller_id, host_id, room) in rows {
        sqlx::query("UPDATE remote_sessions SET status = 'ended', ended_at = ? WHERE id = ?")
            .bind(now())
            .bind(&id)
            .execute(&state.db)
            .await?;
        for who in [&controller_id, &host_id] {
            state
                .hub
                .send(who, "remote.ended", json!({ "id": id }))
                .await;
        }
        crate::livekit::delete_room(&state.config.media.default, &room).await;
    }
    Ok(())
}

/// End all open (pending or active) remote sessions between two users and evict their LiveKit rooms.
pub async fn end_sessions_between(state: &AppState, a: &str, b: &str) -> ApiResult<()> {
    let open: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, controller_id, host_id, room FROM remote_sessions WHERE status IN ('pending','active')
         AND ((controller_id = ?1 AND host_id = ?2) OR (controller_id = ?2 AND host_id = ?1))",
    )
    .bind(a)
    .bind(b)
    .fetch_all(&state.db)
    .await?;
    close_sessions(state, open).await
}

/// End all open remote sessions involving `user_id` (e.g. when their last WebSocket disconnects).
pub async fn end_sessions_for_user(state: &AppState, user_id: &str) -> ApiResult<()> {
    let open: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, controller_id, host_id, room FROM remote_sessions WHERE status IN ('pending','active')
         AND (controller_id = ?1 OR host_id = ?1)",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    close_sessions(state, open).await
}

pub async fn request(
    State(state): State<AppState>,
    AuthUser(me): AuthUser,
    Json(body): Json<RequestBody>,
) -> ApiResult<Json<Value>> {
    state.config.media.require_default()?;
    if body.host_id == me {
        return Err(ApiError::BadRequest("cannot remote into yourself"));
    }
    if !is_mutual_close(&state, &me, &body.host_id).await? {
        return Err(ApiError::Forbidden(
            "remote desktop requires mutual Close Friends",
        ));
    }
    if !state.hub.is_online(&body.host_id).await {
        return Err(ApiError::Conflict("friend is offline"));
    }
    // A new request supersedes any session still open between the pair. Otherwise a session
    // left open by a crash, a page reload or an unanswered prompt blocked the pair forever:
    // neither client remembers its id after a restart, so nobody could end it.
    // Either party may end a session at any time, so ending it here grants nothing new.
    end_sessions_between(&state, &me, &body.host_id).await?;
    let id = new_id();
    let room = format!("remote-{id}");
    sqlx::query(
        "INSERT INTO remote_sessions (id, controller_id, host_id, status, room, created_at)
         VALUES (?, ?, ?, 'pending', ?, ?)",
    )
    .bind(&id)
    .bind(&me)
    .bind(&body.host_id)
    .bind(&room)
    .bind(now())
    .execute(&state.db)
    .await?;
    let from = username(&state, &me).await?;
    state
        .hub
        .send(
            &body.host_id,
            "remote.request",
            json!({ "id": id, "from_id": me, "from": from }),
        )
        .await;
    Ok(Json(json!({ "id": id, "status": "pending" })))
}

#[derive(Deserialize)]
pub struct RespondBody {
    accept: bool,
    /// "view" or "control"; ignored when denying
    mode: Option<String>,
}

pub async fn respond(
    State(state): State<AppState>,
    AuthUser(me): AuthUser,
    Path(id): Path<String>,
    Json(body): Json<RespondBody>,
) -> ApiResult<Json<Value>> {
    let s = load(&state, &id).await?;
    if s.host_id != me {
        return Err(ApiError::Forbidden("only the host can respond"));
    }
    if s.status != "pending" {
        return Err(ApiError::Conflict("session is not pending"));
    }
    if !body.accept {
        sqlx::query("UPDATE remote_sessions SET status = 'denied', ended_at = ? WHERE id = ?")
            .bind(now())
            .bind(&id)
            .execute(&state.db)
            .await?;
        state
            .hub
            .send(&s.controller_id, "remote.denied", json!({ "id": id }))
            .await;
        return Ok(Json(json!({ "id": id, "status": "denied" })));
    }
    let mode = match body.mode.as_deref() {
        Some("view") => "view",
        Some("control") => "control",
        _ => return Err(ApiError::BadRequest("mode must be 'view' or 'control'")),
    };
    // Re-check the friendship: it may have been revoked while the prompt was open.
    if !is_mutual_close(&state, &s.controller_id, &s.host_id).await? {
        return Err(ApiError::Forbidden(
            "remote desktop requires mutual Close Friends",
        ));
    }
    sqlx::query("UPDATE remote_sessions SET status = 'active', mode = ? WHERE id = ?")
        .bind(mode)
        .bind(&id)
        .execute(&state.db)
        .await?;
    state
        .hub
        .send(
            &s.controller_id,
            "remote.accepted",
            json!({ "id": id, "mode": mode }),
        )
        .await;
    Ok(Json(json!({ "id": id, "status": "active", "mode": mode })))
}

pub async fn end(
    State(state): State<AppState>,
    AuthUser(me): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let s = load(&state, &id).await?;
    if s.host_id != me && s.controller_id != me {
        return Err(ApiError::Forbidden("not your session"));
    }
    sqlx::query(
        "UPDATE remote_sessions SET status = 'ended', ended_at = ?
         WHERE id = ? AND status IN ('pending','active')",
    )
    .bind(now())
    .bind(&id)
    .execute(&state.db)
    .await?;
    for who in [&s.controller_id, &s.host_id] {
        state
            .hub
            .send(who, "remote.ended", json!({ "id": id }))
            .await;
    }
    crate::livekit::delete_room(&state.config.media.default, &s.room).await;
    Ok(Json(json!({ "id": id, "status": "ended" })))
}

#[derive(Serialize)]
pub struct TokenResponse {
    url: String,
    token: String,
    room: String,
    role: &'static str,
    mode: String,
}

/// Short-lived LiveKit token for an *active* session, scoped to the caller's role.
pub async fn token(
    State(state): State<AppState>,
    AuthUser(me): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<TokenResponse>> {
    state.config.media.require_default()?;
    let s = load(&state, &id).await?;
    if s.status != "active" {
        return Err(ApiError::Conflict("session is not active"));
    }
    let is_host = s.host_id == me;
    if !is_host && s.controller_id != me {
        return Err(ApiError::Forbidden("not your session"));
    }
    if !is_mutual_close(&state, &s.controller_id, &s.host_id).await? {
        return Err(ApiError::Forbidden(
            "remote desktop requires mutual Close Friends",
        ));
    }
    let mode = s.mode.clone().unwrap_or_else(|| "view".into());
    let grants = if is_host {
        VideoGrants {
            room_join: true,
            room: s.room.clone(),
            can_publish: Some(true),
            can_subscribe: Some(true),
            can_publish_data: Some(false),
            ..Default::default()
        }
    } else {
        VideoGrants {
            room_join: true,
            room: s.room.clone(),
            can_publish: Some(false),
            can_subscribe: Some(true),
            // input events travel over the data channel; only allowed in control mode
            can_publish_data: Some(mode == "control"),
            ..Default::default()
        }
    };
    let jwt = AccessToken::with_api_key(
        &state.config.media.default.key,
        &state.config.media.default.secret,
    )
    .with_identity(&me)
    .with_grants(grants)
    .with_ttl(std::time::Duration::from_secs(300))
    .to_jwt()
    .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(TokenResponse {
        url: state.config.media.default.public_url.clone(),
        token: jwt,
        room: s.room,
        role: if is_host { "host" } else { "controller" },
        mode,
    }))
}

#[cfg(test)]
mod tests {
    use super::mutual_close;

    #[test]
    fn requires_both_directions_accepted_and_close() {
        assert!(mutual_close(Some((true, true)), Some((true, true))));
        assert!(!mutual_close(Some((true, true)), Some((true, false))));
        assert!(!mutual_close(Some((true, false)), Some((true, true))));
        assert!(!mutual_close(Some((true, true)), None));
        assert!(!mutual_close(Some((false, true)), Some((true, true))));
        assert!(!mutual_close(None, None));
    }
}
