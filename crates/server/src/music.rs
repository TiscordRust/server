//! Interactive Bot Apps & Music Player Bridge Proxy (`music-player`).
//!
//! All music resolution, YouTube/SoundCloud/Spotify scraping, cookie pools, proxies,
//! queues, playlists, FairQueue, artist radio, prefetching, and audio caching now live
//! in the standalone [`tiscord-music-bot`](https://github.com/TiscordRust/tiscord-music-bot)
//! service, which connects outbound to Tiscord over `/api/bots/music-bridge`.
//!
//! Tiscord keeps:
//! - Authoritative guild RBAC (`effective_permissions` + `music_settings.dj_role_id` mirror)
//! - Music-only authorization independent of chat membership
//! - Rate limiting on user-facing music endpoints
//! - Authoritative voice channel listener counts
//! - HMAC-signed `/api/guilds/{id}/music/stream/{tid}?st=...` audio streaming proxy

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    music_bridge::{decorate_state_payload, verify_stream_token},
    now,
    roles::{
        PERM_ADMINISTRATOR, PERM_MANAGE_MUSIC, PERM_MANAGE_SERVER, effective_permissions, has_perm,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MusicRole {
    Admin,
    Dj,
    Member,
}

impl MusicRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Dj => "dj",
            Self::Member => "member",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MusicLink {
    bot_id: String,
}

/// Empty ID disconnects the player. No membership or device admission.
pub async fn set_music_bot(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Json(body): Json<MusicLink>,
) -> ApiResult<Json<Value>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    crate::roles::require_perm(
        &s,
        &guild_id,
        &me,
        PERM_MANAGE_SERVER,
        "Manage Server required",
    )
    .await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let previous: Option<String> =
        sqlx::query_scalar("SELECT bot_id FROM guild_music_links WHERE guild_id=?")
            .bind(&guild_id)
            .fetch_optional(&mut *tx)
            .await?;
    let id = body.bot_id.as_str();
    if !id.is_empty() && previous.as_deref().is_some_and(|p| p != id) {
        return Err(ApiError::Conflict(
            "Disconnect the current player before linking another",
        ));
    }
    if !id.is_empty() {
        let eligible: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND is_bot=1 AND bot_owner_id=?2
             AND bot_token_hash IS NOT NULL AND NOT EXISTS
             (SELECT 1 FROM guild_bans WHERE guild_id=?3 AND user_id=?1))",
        )
        .bind(id)
        .bind(&me)
        .bind(&guild_id)
        .fetch_one(&mut *tx)
        .await?;
        if !eligible {
            return Err(ApiError::Forbidden(
                "choose an active bot you own that is not banned",
            ));
        }
        sqlx::query(
            "INSERT INTO guild_music_links(guild_id,bot_id) VALUES(?,?)
            ON CONFLICT(guild_id) DO UPDATE SET bot_id=excluded.bot_id",
        )
        .bind(&guild_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("DELETE FROM guild_music_links WHERE guild_id=?")
            .bind(&guild_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    if let Some(bot_id) = previous
        .as_deref()
        .or_else(|| (!id.is_empty()).then_some(id))
    {
        s.music_bridge.refresh_links(&s.db, bot_id).await;
    }
    let event = if id.is_empty() {
        "music.unlinked"
    } else {
        "music.linked"
    };
    crate::roles::log_audit(
        &s,
        &guild_id,
        &me,
        event,
        (!id.is_empty()).then_some(id),
        "Music only",
    )
    .await;
    crate::roles::broadcast_guild_event(
        &s,
        &guild_id,
        "music.link_changed",
        &json!({"guild_id":guild_id}),
    )
    .await;
    Ok(Json(json!({"bot_id":id})))
}

async fn get_dj_role_id(s: &AppState, guild_id: &str) -> ApiResult<Option<String>> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT dj_role_id FROM music_settings WHERE guild_id = ?")
            .bind(guild_id)
            .fetch_optional(&s.db)
            .await?;
    Ok(row.and_then(|(r,)| r))
}

async fn mirror_dj_role_id(
    s: &AppState,
    guild_id: &str,
    dj_role_id: Option<&str>,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO music_settings (guild_id, dj_role_id, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(guild_id) DO UPDATE SET dj_role_id = excluded.dj_role_id, updated_at = excluded.updated_at",
    )
    .bind(guild_id)
    .bind(dj_role_id)
    .bind(now())
    .execute(&s.db)
    .await?;
    Ok(())
}

async fn resolve_music_role(s: &AppState, guild_id: &str, user_id: &str) -> ApiResult<MusicRole> {
    let perms = effective_permissions(s, guild_id, user_id)
        .await?
        .ok_or(ApiError::Forbidden("not a member of this server"))?;
    if has_perm(perms, PERM_ADMINISTRATOR) || has_perm(perms, PERM_MANAGE_SERVER) {
        return Ok(MusicRole::Admin);
    }
    if has_perm(perms, PERM_MANAGE_MUSIC) {
        return Ok(MusicRole::Dj);
    }
    if let Some(dj_rid) = get_dj_role_id(s, guild_id).await? {
        let has_dj_role: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM member_roles WHERE guild_id = ? AND user_id = ? AND role_id = ?",
        )
        .bind(guild_id)
        .bind(user_id)
        .bind(&dj_rid)
        .fetch_one(&s.db)
        .await?;
        if has_dj_role > 0 {
            return Ok(MusicRole::Dj);
        }
    }
    Ok(MusicRole::Member)
}

async fn lookup_username(s: &AppState, user_id: &str) -> String {
    sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&s.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "User".to_string())
}

pub async fn count_voice_listeners(
    s: &AppState,
    _guild_id: &str,
    channel_id: Option<&str>,
) -> usize {
    match channel_id.map(str::trim).filter(|c| !c.is_empty()) {
        Some(cid) => s.hub.voice_in_channel(cid).await.len(),
        None => 0,
    }
}

async fn user_voice_channel_in_guild(
    s: &AppState,
    guild_id: &str,
    user_id: &str,
) -> Option<String> {
    s.hub
        .voice_get(user_id)
        .await
        .filter(|vs| vs.guild_id == guild_id && !vs.channel_id.is_empty())
        .map(|vs| vs.channel_id)
}

async fn require_voice_channel(s: &AppState, guild_id: &str, user_id: &str) -> ApiResult<String> {
    user_voice_channel_in_guild(s, guild_id, user_id)
        .await
        .ok_or(ApiError::BadRequest(
            "Join a voice channel in this server to play or control music",
        ))
}

async fn actor_json(
    s: &AppState,
    guild_id: &str,
    user_id: &str,
    role: MusicRole,
    channel_id: Option<&str>,
) -> Value {
    let username = lookup_username(s, user_id).await;
    let listeners = count_voice_listeners(s, guild_id, channel_id).await;
    json!({
        "id": user_id,
        "username": username,
        "role": role.as_str(),
        "listeners": listeners,
        "channel_id": channel_id,
    })
}

pub async fn on_voice_member_joined(
    s: AppState,
    guild_id: String,
    channel_id: String,
    user_id: String,
) {
    if channel_id.is_empty() {
        return;
    }
    let Ok(Some(_)) = s.music_bridge.bot_for_guild(&s.db, &guild_id).await else {
        return;
    };
    let Ok(role) = resolve_music_role(&s, &guild_id, &user_id).await else {
        return;
    };
    let actor = actor_json(&s, &guild_id, &user_id, role, Some(&channel_id)).await;
    if let Ok(state) = call_state_rpc(
        &s,
        &guild_id,
        "get_state",
        actor,
        json!({ "channel_id": channel_id }),
    )
    .await
    {
        s.hub.send(&user_id, "music.state", &state).await;
    }
}

pub async fn on_voice_member_left(
    s: AppState,
    guild_id: String,
    channel_id: String,
    user_id: String,
) {
    if channel_id.is_empty() {
        return;
    }
    let Ok(Some(_)) = s.music_bridge.bot_for_guild(&s.db, &guild_id).await else {
        return;
    };
    let remaining = s.hub.voice_in_channel(&channel_id).await.len();
    let actor = json!({
        "id": user_id,
        "username": "",
        "role": "member",
        "listeners": remaining,
        "channel_id": channel_id,
    });
    let _ = s
        .music_bridge
        .call_rpc(
            &s.db,
            &guild_id,
            "voice_member_left",
            actor,
            json!({
                "channel_id": channel_id,
                "user_id": user_id,
                "remaining_listeners": remaining,
            }),
        )
        .await;
}

async fn call_state_rpc(
    s: &AppState,
    guild_id: &str,
    op: &str,
    actor: Value,
    payload: Value,
) -> ApiResult<Value> {
    let role = actor["role"].clone();
    let mut result = s
        .music_bridge
        .call_rpc(&s.db, guild_id, op, actor, payload)
        .await?;
    if op == "create_playlist" {
        return Ok(result);
    }
    let state = if result.get("state").is_some() {
        &mut result["state"]
    } else {
        &mut result
    };
    if !state["playback"].is_object()
        || !state["settings"].is_object()
        || !state["engine"].is_object()
    {
        return Err(ApiError::ServiceUnavailable("invalid music bot response"));
    }
    state["my_role"] = role;
    let listeners = count_voice_listeners(
        s,
        guild_id,
        state["channel_id"]
            .as_str()
            .or_else(|| state["settings"]["channel_id"].as_str()),
    )
    .await;
    decorate_state_payload(&s.config.jwt_secret, guild_id, state, listeners);
    if op == "queue_playlist" {
        return Ok(state.take());
    }
    Ok(result)
}

// ---------- Request/Response DTOs (preserving apps/ui contract) ----------

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: String,
    #[serde(default = "default_source")]
    pub source: String,
}
fn default_source() -> String {
    "auto".into()
}

#[derive(Deserialize)]
pub struct ArtistSearchQuery {
    pub q: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtistProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub subtitle: String,
    pub source: String,
    #[serde(default)]
    pub thumbnail_url: Option<String>,
}

#[derive(Deserialize)]
pub struct ArtistRadioBody {
    pub artists: Vec<ArtistProfile>,
    #[serde(default = "default_radio_count")]
    pub count: usize,
    #[serde(default = "default_true")]
    pub shuffle: bool,
    #[serde(default)]
    #[allow(dead_code)]
    pub channel_id: Option<String>,
}
fn default_radio_count() -> usize {
    20
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrackDraft {
    pub title: String,
    pub artist: String,
    pub duration_ms: i64,
    pub source: String,
    pub source_url: String,
    pub resolved_query: String,
    #[serde(default)]
    pub thumbnail_url: Option<String>,
}

#[derive(Deserialize)]
pub struct EnqueueBody {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub track: Option<TrackDraft>,
    #[serde(default)]
    pub play_next: bool,
    #[serde(default)]
    #[allow(dead_code)]
    pub channel_id: Option<String>,
}

#[derive(Deserialize)]
pub struct MoveBody {
    pub direction: Option<String>,
    pub to_index: Option<usize>,
}

#[derive(Deserialize)]
pub struct ControlBody {
    pub action: String,
    #[serde(default)]
    pub position_ms: Option<i64>,
    #[serde(default)]
    pub volume: Option<i64>,
    #[serde(default)]
    pub repeat_mode: Option<String>,
    #[serde(default)]
    pub queue_mode: Option<String>,
    #[serde(default)]
    pub track_id: Option<String>,
}

fn nullable_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateSettingsBody {
    #[serde(
        default,
        deserialize_with = "nullable_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub dj_role_id: Option<Option<String>>,
    #[serde(default)]
    pub queue_mode: Option<String>,
    #[serde(default)]
    pub repeat_mode: Option<String>,
    #[serde(default)]
    pub volume: Option<i64>,
    #[serde(default)]
    pub max_queue_size: Option<i64>,
    #[serde(default)]
    pub max_track_secs: Option<i64>,
    #[serde(default)]
    pub vote_skip_ratio: Option<i64>,
    #[serde(
        default,
        deserialize_with = "nullable_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub auto_playlist_id: Option<Option<String>>,
    #[serde(default)]
    pub auto_playlist_shuffle: Option<bool>,
    #[serde(default)]
    pub auto_playlist_auto_skip: Option<bool>,
}

#[derive(Deserialize)]
pub struct StreamQuery {
    #[serde(default)]
    pub st: Option<String>,
}

#[derive(Deserialize)]
pub struct CreatePlaylistBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub save_current_queue: bool,
}

// ---------- HTTP Handlers ----------

pub async fn get_music_state(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = user_voice_channel_in_guild(&s, &guild_id, &me).await;
    let actor = actor_json(&s, &guild_id, &me, role, channel_id.as_deref()).await;
    Ok(Json(
        call_state_rpc(
            &s,
            &guild_id,
            "get_state",
            actor,
            json!({ "channel_id": channel_id }),
        )
        .await?,
    ))
}

pub async fn search_music(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Query(q): Query<SearchQuery>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    s.action_limiter.check(
        "music-search",
        &me,
        std::time::Duration::from_secs(60),
        20,
        "too many searches — wait a moment",
    )?;
    let channel_id = user_voice_channel_in_guild(&s, &guild_id, &me).await;
    let actor = actor_json(&s, &guild_id, &me, role, channel_id.as_deref()).await;
    let res = s
        .music_bridge
        .call_rpc(
            &s.db,
            &guild_id,
            "search",
            actor,
            json!({ "q": q.q, "source": q.source }),
        )
        .await?;
    Ok(Json(res))
}

pub async fn search_artists(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Query(q): Query<ArtistSearchQuery>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    s.action_limiter.check(
        "music-artist-search",
        &me,
        std::time::Duration::from_secs(60),
        20,
        "too many artist searches — wait a moment",
    )?;
    let channel_id = user_voice_channel_in_guild(&s, &guild_id, &me).await;
    let actor = actor_json(&s, &guild_id, &me, role, channel_id.as_deref()).await;
    let res = s
        .music_bridge
        .call_rpc(
            &s.db,
            &guild_id,
            "search_artists",
            actor,
            json!({ "q": q.q }),
        )
        .await?;
    Ok(Json(res))
}

pub async fn start_artist_radio(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Json(b): Json<ArtistRadioBody>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    s.action_limiter.check(
        "music-radio",
        &me,
        std::time::Duration::from_secs(60),
        10,
        "too many radio requests — wait a moment",
    )?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    let payload = json!({
        "artists": b.artists,
        "count": b.count,
        "shuffle": b.shuffle,
        "channel_id": channel_id,
    });
    Ok(Json(
        call_state_rpc(&s, &guild_id, "artist_radio", actor, payload).await?,
    ))
}

pub async fn enqueue_music(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Json(b): Json<EnqueueBody>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    s.action_limiter.check(
        "music-enqueue",
        &me,
        std::time::Duration::from_secs(60),
        30,
        "too many queue requests — wait a moment",
    )?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    let payload = json!({
        "query": b.query,
        "source": b.source,
        "track": b.track,
        "play_next": b.play_next,
        "channel_id": channel_id,
    });
    Ok(Json(
        call_state_rpc(&s, &guild_id, "enqueue", actor, payload).await?,
    ))
}

pub async fn move_queue_track(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath((guild_id, track_id)): AxumPath<(String, String)>,
    Json(b): Json<MoveBody>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    let payload = json!({
        "track_id": track_id,
        "direction": b.direction,
        "to_index": b.to_index,
        "channel_id": channel_id,
    });
    Ok(Json(
        call_state_rpc(&s, &guild_id, "move_track", actor, payload).await?,
    ))
}

pub async fn remove_queue_track(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath((guild_id, track_id)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    Ok(Json(
        call_state_rpc(
            &s,
            &guild_id,
            "remove_track",
            actor,
            json!({ "track_id": track_id, "channel_id": channel_id }),
        )
        .await?,
    ))
}

pub async fn clear_queue(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    Ok(Json(
        call_state_rpc(
            &s,
            &guild_id,
            "clear_queue",
            actor,
            json!({ "channel_id": channel_id }),
        )
        .await?,
    ))
}

pub async fn control_music(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Json(b): Json<ControlBody>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    let payload = json!({
        "action": b.action,
        "position_ms": b.position_ms,
        "volume": b.volume,
        "repeat_mode": b.repeat_mode,
        "queue_mode": b.queue_mode,
        "track_id": b.track_id,
        "channel_id": channel_id,
    });
    Ok(Json(
        call_state_rpc(&s, &guild_id, "control", actor, payload).await?,
    ))
}

pub async fn update_music_settings(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Json(b): Json<UpdateSettingsBody>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    if role != MusicRole::Admin {
        return Err(ApiError::Forbidden(
            "Manage Server permission required to change Music Bot settings",
        ));
    }
    let channel_id = user_voice_channel_in_guild(&s, &guild_id, &me).await;
    let actor = actor_json(&s, &guild_id, &me, role, channel_id.as_deref()).await;
    Ok(Json(apply_settings(&s, &guild_id, actor, b).await?))
}

async fn apply_settings(
    s: &AppState,
    guild_id: &str,
    actor: Value,
    mut b: UpdateSettingsBody,
) -> ApiResult<Value> {
    if let Some(ref maybe_role) = b.dj_role_id {
        let cleaned = maybe_role
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        if let Some(rid) = cleaned {
            let exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM guild_roles WHERE id = ? AND guild_id = ?",
            )
            .bind(rid)
            .bind(guild_id)
            .fetch_one(&s.db)
            .await?;
            if exists == 0 {
                return Err(ApiError::BadRequest("DJ role not found in this server"));
            }
        }
        b.dj_role_id = Some(cleaned.map(str::to_owned));
    }
    let payload = serde_json::to_value(&b).map_err(|e| ApiError::Internal(e.to_string()))?;
    let result = call_state_rpc(s, guild_id, "update_settings", actor, payload).await?;
    if let Some(id) = b.dj_role_id {
        mirror_dj_role_id(s, guild_id, id.as_deref()).await?;
    }
    Ok(result)
}

fn content_range_length(cr: &str) -> Option<u64> {
    let range_spec = cr.strip_prefix("bytes ")?.split('/').next()?;
    let (start_s, end_s) = range_spec.split_once('-')?;
    let start = start_s.parse::<u64>().ok()?;
    let end = end_s.parse::<u64>().ok()?;
    (end >= start).then_some(end - start + 1)
}

pub async fn stream_track(
    State(s): State<AppState>,
    AxumPath((guild_id, track_id)): AxumPath<(String, String)>,
    Query(q): Query<StreamQuery>,
    headers: HeaderMap,
) -> Response {
    let tok = q.st.as_deref().unwrap_or("");
    if !verify_stream_token(&s.config.jwt_secret, &guild_id, &track_id, tok) {
        return ApiError::Unauthorized.into_response();
    }
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let stream = match s
        .music_bridge
        .open_stream(&s.db, &guild_id, &track_id, range)
        .await
    {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if stream.status >= 400 {
        let msg = stream
            .error
            .unwrap_or_else(|| "audio stream unavailable".to_string());
        let st = StatusCode::from_u16(stream.status).unwrap_or(StatusCode::BAD_GATEWAY);
        return (st, Json(json!({ "error": msg }))).into_response();
    }
    if !matches!(stream.status, 200 | 206) {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let status = StatusCode::from_u16(stream.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder()
        .status(status)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_TYPE, stream.content_type)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "private, max-age=3600");
    if let Some(cr) = stream.content_range {
        if let Some(len) = content_range_length(&cr) {
            builder = builder.header(header::CONTENT_LENGTH, len.to_string());
        }
        builder = builder.header(header::CONTENT_RANGE, cr);
    } else if let Some(total) = stream.total_length {
        builder = builder.header(header::CONTENT_LENGTH, total.to_string());
    }
    builder
        .body(stream.body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn create_playlist(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
    Json(b): Json<CreatePlaylistBody>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = if b.save_current_queue {
        Some(require_voice_channel(&s, &guild_id, &me).await?)
    } else {
        user_voice_channel_in_guild(&s, &guild_id, &me).await
    };
    let actor = actor_json(&s, &guild_id, &me, role, channel_id.as_deref()).await;
    let payload = json!({
        "name": b.name,
        "description": b.description,
        "source_url": b.source_url,
        "from_queue": b.save_current_queue,
        "channel_id": channel_id,
    });
    Ok(Json(
        call_state_rpc(&s, &guild_id, "create_playlist", actor, payload).await?,
    ))
}

pub async fn delete_playlist(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath((guild_id, playlist_id)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = user_voice_channel_in_guild(&s, &guild_id, &me).await;
    let actor = actor_json(&s, &guild_id, &me, role, channel_id.as_deref()).await;
    Ok(Json(
        call_state_rpc(
            &s,
            &guild_id,
            "delete_playlist",
            actor,
            json!({ "playlist_id": playlist_id, "channel_id": channel_id }),
        )
        .await?,
    ))
}

pub async fn queue_playlist(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath((guild_id, playlist_id)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let role = resolve_music_role(&s, &guild_id, &me).await?;
    let channel_id = require_voice_channel(&s, &guild_id, &me).await?;
    let actor = actor_json(&s, &guild_id, &me, role, Some(&channel_id)).await;
    Ok(Json(
        call_state_rpc(
            &s,
            &guild_id,
            "queue_playlist",
            actor,
            json!({ "playlist_id": playlist_id, "channel_id": channel_id }),
        )
        .await?,
    ))
}

// ---------- Guild Interactive Bot Apps Registry ----------

pub async fn list_guild_apps(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    AxumPath(guild_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let perms = effective_permissions(&s, &guild_id, &me)
        .await?
        .ok_or(ApiError::Forbidden("not a member of this server"))?;
    let is_enc: i64 = sqlx::query_scalar("SELECT is_encrypted FROM guilds WHERE id = ?")
        .bind(&guild_id)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::NotFound)?;

    let music_bot:Option<(String,String)>=sqlx::query_as(
        "SELECT u.id,u.username FROM guild_music_links l JOIN users u ON u.id=l.bot_id WHERE l.guild_id=?")
        .bind(&guild_id).fetch_optional(&s.db).await?;
    let connected_bot = s.music_bridge.bot_for_guild(&s.db, &guild_id).await?;
    let bot_online = connected_bot.is_some();
    let engine_json = connected_bot
        .as_ref()
        .map(|b| b.engine.clone())
        .unwrap_or_else(|| {
            json!({
                "engine": "external-bot-disconnected",
                "native_rust": true,
                "youtube_innertube": false,
                "youtube_cookie_configured": false,
                "soundcloud_v2": false,
                "spotify_api_configured": false,
                "invidious_fallbacks": 0,
                "piped_fallbacks": 0,
                "cache_dir": "external",
                "cache_limit_mb": 0,
            })
        });
    let capabilities = connected_bot
        .as_ref()
        .map(|b| json!(b.capabilities))
        .unwrap_or_else(|| {
            json!([
                "Standalone tiscord-music-bot service (Bot Token + WS bridge)",
                "Invite a Music Bot account to this server to enable playback",
            ])
        });
    let tagline = if let Some(ref b) = connected_bot {
        format!(
            "Powered by external bot {} (v{}) via WebSocket bridge.",
            b.username, b.version
        )
    } else {
        "No external tiscord-music-bot is connected to this server yet. Create a bot in Bot Apps → My Bot Accounts and link it here.".to_string()
    };

    let built_in = json!([
        {
            "id": "music-player",
            "name": "Music Player",
            "tagline": tagline,
            "category": "Audio & Media",
            "ui_mode": "embedded_panel",
            "available": bot_online,
            "enabled": bot_online,
            "capabilities": capabilities,
            "engine": engine_json,
        }
    ]);

    type BotRow = (String, String, Option<String>, Option<i64>);
    let bots: Vec<BotRow> = sqlx::query_as(
        "SELECT u.id, u.username, u.bio, u.avatar_updated_at
         FROM guild_members gm
         JOIN users u ON u.id = gm.user_id
         WHERE gm.guild_id = ? AND u.is_bot = 1
         ORDER BY u.username ASC",
    )
    .bind(&guild_id)
    .fetch_all(&s.db)
    .await?;

    let mut installed_bots = Vec::with_capacity(bots.len());
    for (bid, username, bio, av) in bots {
        type CmdRow = (String, String, String, String);
        let cmds: Vec<CmdRow> = sqlx::query_as(
            "SELECT id, name, description, options_json FROM bot_slash_commands
             WHERE bot_id = ? AND (guild_id = ? OR guild_id IS NULL)
             ORDER BY name ASC",
        )
        .bind(&bid)
        .bind(&guild_id)
        .fetch_all(&s.db)
        .await?;
        installed_bots.push(json!({
            "id": bid,
            "username": username,
            "bio": bio,
            "avatar_updated_at": av,
            "commands": cmds.into_iter().map(|(id, name, description, opts)| json!({
                "id": id,
                "name": name,
                "description": description,
                "options": serde_json::from_str::<Value>(&opts).unwrap_or(json!([])),
            })).collect::<Vec<_>>(),
        }));
    }

    Ok(Json(json!({
        "guild_id": guild_id,
        "is_encrypted": is_enc != 0,
        "music_bot": music_bot.map(|(id,username)|json!({"id":id,"username":username})),
        "can_manage_server": has_perm(perms, PERM_MANAGE_SERVER),
        "can_manage_music": has_perm(perms, PERM_MANAGE_MUSIC) || has_perm(perms, PERM_MANAGE_SERVER),
        "built_in_apps": built_in,
        "guild_bots": installed_bots,
    })))
}

// ---------- Superadmin Helpers (panel-authenticated) ----------

pub async fn admin_guild_state(s: &AppState, guild_id: &str) -> ApiResult<Value> {
    let actor = json!({
        "id": "superadmin",
        "username": "Superadmin",
        "role": "admin",
        "listeners": count_voice_listeners(s, guild_id, None).await,
    });
    let mut payload = call_state_rpc(s, guild_id, "get_state", actor, json!({})).await?;
    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, name FROM guild_roles WHERE guild_id = ? ORDER BY position DESC",
    )
    .bind(guild_id)
    .fetch_all(&s.db)
    .await?;
    payload["roles"] = json!(
        roles
            .into_iter()
            .map(|(id, name)| json!({ "id": id, "name": name }))
            .collect::<Vec<_>>()
    );
    Ok(payload)
}

pub async fn admin_update_settings(
    s: &AppState,
    guild_id: &str,
    body: UpdateSettingsBody,
) -> ApiResult<Value> {
    let actor = json!({
        "id": "superadmin",
        "username": "Superadmin",
        "role": "admin",
        "listeners": count_voice_listeners(s, guild_id, None).await,
    });
    apply_settings(s, guild_id, actor, body).await
}

pub async fn admin_control_guild(s: &AppState, guild_id: &str, action: &str) -> ApiResult<Value> {
    let actor = json!({
        "id": "superadmin",
        "username": "Superadmin",
        "role": "admin",
        "listeners": count_voice_listeners(s, guild_id, None).await,
    });
    if action == "clear_queue" {
        return call_state_rpc(s, guild_id, "clear_queue", actor, json!({})).await;
    }
    call_state_rpc(s, guild_id, "control", actor, json!({ "action": action })).await
}
