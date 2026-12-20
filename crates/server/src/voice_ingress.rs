//! LiveKit `voice-ingress` Webhook Receiver (`POST /api/livekit/webhook`).
//! - Cryptographically verifies LiveKit `Authorization` JWT + body SHA-256 digest using
//!   `livekit_api::webhooks::WebhookReceiver` (`TokenVerifier`).
//! - Authoritatively reconciles `Hub` guild voice presence on `participant_joined`,
//!   `participant_left`, `participant_connection_aborted`, and `room_finished` (eliminating
//!   "ghost" voice members when a client crashes or loses network abruptly).
//! - Finalizes 1-on-1 DM calls (`call-<id>`) on `participant_left` / `room_finished` and records
//!   call duration / missed-call summary messages.
//! - Enforces anti-DoS video track resolution bounds (`<= 3840x2160` 4K UHD) on `track_published`.

use axum::{Json, extract::State, http::HeaderMap};
use livekit_api::{access_token::TokenVerifier, webhooks::WebhookReceiver};
use serde_json::{Value, json};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
};

pub const MAX_VIDEO_WIDTH: u32 = 3840;
pub const MAX_VIDEO_HEIGHT: u32 = 2160;

fn extract_webhook_jwt(headers: &HeaderMap) -> ApiResult<&str> {
    let raw = headers
        .get("authorization")
        .ok_or(ApiError::Unauthorized)?
        .to_str()
        .map_err(|_| ApiError::Unauthorized)?
        .trim();
    if raw.is_empty() {
        return Err(ApiError::Unauthorized);
    }
    if let Some(rest) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        let t = rest.trim();
        if t.is_empty() {
            return Err(ApiError::Unauthorized);
        }
        Ok(t)
    } else {
        Ok(raw)
    }
}

pub async fn handle_livekit_webhook(
    State(s): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> ApiResult<Json<Value>> {
    let auth_jwt = extract_webhook_jwt(&headers)?;
    // The untrusted issuer selects a key only. Authenticate the JWT and body before any room lookup.
    #[derive(serde::Deserialize)]
    struct Issuer {
        iss: String,
    }
    let issuer = jsonwebtoken::dangerous::insecure_decode::<Issuer>(auth_jwt)
        .map_err(|_| ApiError::Unauthorized)?
        .claims
        .iss;
    let backend = &s.config.media.for_issuer(&issuer)?;
    let verifier = TokenVerifier::with_api_key(&backend.key, &backend.secret);
    let receiver = WebhookReceiver::new(verifier);
    let event = receiver
        .receive(&body, auth_jwt)
        .map_err(|_| ApiError::Unauthorized)?;

    if backend.id != crate::media::DEFAULT {
        backend.require_trusted(&mut *s.db.acquire().await?).await?;
    } else {
        s.config
            .media
            .last_default_webhook
            .store(crate::now(), std::sync::atomic::Ordering::Relaxed);
    }
    let room_name = event
        .room
        .as_ref()
        .map(|r| r.name.as_str())
        .unwrap_or_default();

    let channel = if let Some(name) = room_name.strip_prefix("voice-") {
        let id = name.split('.').next().unwrap_or_default();
        let (assigned, physical_room) = crate::media::current(&s, id).await?;
        if assigned.id != backend.id || physical_room != room_name {
            // Do not touch the live assignment on a delayed or misdirected callback.
            return Err(ApiError::Forbidden("wrong media backend or room"));
        }
        Some(id)
    } else {
        if backend.id != crate::media::DEFAULT {
            return Err(ApiError::Forbidden(
                "this backend only serves assigned voice rooms",
            ));
        }
        None
    };

    backend.received_webhook();
    match event.event.as_str() {
        "participant_joined" => {
            if let (Some(group), Some(p)) =
                (room_name.strip_prefix("group-"), event.participant.as_ref())
                && !crate::groups::is_group_member(&s, group, &p.identity).await?
            {
                crate::livekit::remove_participant(backend, room_name, &p.identity).await;
            }
            if let (Some(call_id), Some(p)) =
                (room_name.strip_prefix("call-"), event.participant.as_ref())
            {
                let active: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM dm_calls WHERE id = ? AND status = 'active' AND (caller_id = ? OR callee_id = ?))",
                )
                .bind(call_id)
                .bind(&p.identity)
                .bind(&p.identity)
                .fetch_one(&s.db)
                .await?;
                if !active {
                    crate::livekit::remove_participant(backend, room_name, &p.identity).await;
                }
            }
            if let (Some(remote_id), Some(p)) = (
                room_name.strip_prefix("remote-"),
                event.participant.as_ref(),
            ) {
                let active: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM remote_sessions WHERE id = ? AND status = 'active' AND (host_id = ? OR controller_id = ?))",
                )
                .bind(remote_id)
                .bind(&p.identity)
                .bind(&p.identity)
                .fetch_one(&s.db)
                .await?;
                if !active {
                    crate::livekit::remove_participant(backend, room_name, &p.identity).await;
                }
            }
            if let (Some(channel_id), Some(p)) = (channel, event.participant.as_ref()) {
                let uid = p.identity.trim();
                if !uid.is_empty() {
                    reconcile_voice_join(&s, backend, room_name, channel_id, uid).await?;
                }
            }
        }
        "participant_left" | "participant_connection_aborted" => {
            if let (Some(channel_id), Some(p)) = (channel, event.participant.as_ref()) {
                let uid = p.identity.trim();
                if !uid.is_empty()
                    && let Some(old) = s.hub.voice_leave_channel(uid, channel_id).await
                {
                    crate::api::broadcast_voice_state(&s, &old.guild_id, &old, false).await;
                }
            } else if let Some(call_id) = room_name.strip_prefix("call-") {
                let _ = crate::calls::finish_call_by_id(&s, call_id).await;
            }
        }
        "room_finished" => {
            if let Some(channel_id) = channel {
                for old in s.hub.voice_leave_all_in_channel(channel_id).await {
                    crate::api::broadcast_voice_state(&s, &old.guild_id, &old, false).await;
                }
                crate::media::release(&s.db, &backend.id, room_name, event.created_at).await?;
            } else if let Some(call_id) = room_name.strip_prefix("call-") {
                let _ = crate::calls::finish_call_by_id(&s, call_id).await;
            }
        }
        "track_published" => {
            // TrackType::Video == 1 in LiveKit protobuf.
            if let (Some(p), Some(track)) = (event.participant.as_ref(), event.track.as_ref())
                && track.r#type == 1
                && (backend.audio_only()
                    || track.width > MAX_VIDEO_WIDTH
                    || track.height > MAX_VIDEO_HEIGHT)
            {
                let uid = p.identity.trim();
                let reason = if backend.audio_only() {
                    "Video publishing is disabled on audio-only regional media backends"
                } else {
                    "Video resolution exceeds 4K UHD (3840x2160) maximum"
                };
                tracing::warn!(
                    "voice-ingress: muting disallowed video track {} ({}x{}) from {} in {}: {}",
                    track.sid,
                    track.width,
                    track.height,
                    uid,
                    room_name,
                    reason
                );
                crate::livekit::mute_published_track(backend, room_name, uid, &track.sid, true)
                    .await?;
                if !uid.is_empty() {
                    s.hub
                        .send(
                            uid,
                            "voice.track_rejected",
                            json!({
                                "room": room_name,
                                "track_sid": track.sid,
                                "width": track.width,
                                "height": track.height,
                                "max_width": MAX_VIDEO_WIDTH,
                                "max_height": MAX_VIDEO_HEIGHT,
                                "reason": reason,
                            }),
                        )
                        .await;
                }
                return Ok(Json(json!({
                    "ok": true,
                    "event": event.event,
                    "track_rejected": true,
                })));
            }
        }
        _ => {}
    }

    Ok(Json(json!({ "ok": true, "event": event.event })))
}

async fn reconcile_voice_join(
    s: &AppState,
    backend: &crate::media::Backend,
    room_name: &str,
    channel_id: &str,
    user_id: &str,
) -> ApiResult<()> {
    let ch: Option<(String, String)> =
        sqlx::query_as("SELECT guild_id, kind FROM channels WHERE id = ?")
            .bind(channel_id)
            .fetch_optional(&s.db)
            .await?;
    let Some((guild_id, kind)) = ch else {
        crate::livekit::remove_participant(backend, room_name, user_id).await;
        return Ok(());
    };
    if kind != "voice" {
        crate::livekit::remove_participant(backend, room_name, user_id).await;
        return Ok(());
    }
    let perms =
        crate::roles::effective_channel_permissions(s, &guild_id, channel_id, user_id).await?;
    let Some(perms) = perms else {
        crate::livekit::remove_participant(backend, room_name, user_id).await;
        return Ok(());
    };
    let required = crate::roles::PERM_VIEW_CHANNEL | crate::roles::PERM_VOICE_CONNECT;
    if (perms & required) != required {
        crate::livekit::remove_participant(backend, room_name, user_id).await;
        return Ok(());
    }

    // If the user is already recorded in this voice channel via WebSocket, keep existing self mute/deafen flags.
    if s.hub
        .voice_get(user_id)
        .await
        .is_some_and(|v| v.channel_id == channel_id)
    {
        return Ok(());
    }

    let Ok((username,)) = sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&s.db)
        .await
    else {
        return Ok(());
    };
    let (server_muted, server_deafened): (i64, i64) = sqlx::query_as(
        "SELECT server_muted, server_deafened FROM guild_members WHERE guild_id = ? AND user_id = ?",
    )
    .bind(&guild_id)
    .bind(user_id)
    .fetch_one(&s.db)
    .await
    .unwrap_or((0, 0));

    if let Some(old) = s.hub.voice_leave(user_id, None).await {
        crate::api::broadcast_voice_state(s, &old.guild_id, &old, false).await;
    }

    let v = crate::hub::VoiceState {
        user_id: user_id.to_string(),
        username,
        guild_id: guild_id.clone(),
        channel_id: channel_id.to_string(),
        camera_on: false,
        sharing: false,
        self_muted: false,
        self_deafened: false,
        server_muted: server_muted != 0,
        server_deafened: server_deafened != 0,
        priority: crate::roles::has_perm(perms, crate::roles::PERM_PRIORITY_SPEAKER),
        socket: 0,
    };
    s.hub.voice_join(v.clone()).await;
    crate::api::broadcast_voice_state(s, &guild_id, &v, true).await;
    Ok(())
}
