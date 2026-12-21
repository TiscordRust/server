//! Pinned messages, message threads, custom server emojis, server soundboard,
//! TeamSpeak-style Poke alerts, Whisper Lists, and AFK auto-move.
use std::{collections::HashSet, path::PathBuf};

use axum::{
    Json,
    extract::{Multipart, Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::IntoResponse,
};
use livekit_api::access_token::{AccessToken, VideoGrants};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    new_id, now,
    roles::{
        PERM_CREATE_THREADS, PERM_MANAGE_EXPRESSIONS, PERM_MANAGE_MESSAGES, PERM_MANAGE_SERVER,
        PERM_MENTION_EVERYONE, PERM_POKE_MEMBERS, PERM_SEND_MESSAGES, PERM_USE_SOUNDBOARD,
        PERM_VIEW_CHANNEL, PERM_VOICE_SPEAK, broadcast_channel_viewers, broadcast_guild_event,
        check_not_timed_out, effective_permissions, has_perm, log_audit, require_channel_perm,
        require_perm,
    },
};

pub const MAX_EMOJI_BYTES: usize = 512 * 1024; // 512 KiB
pub const MAX_SOUND_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

const BUILTIN_SOUNDS: &[(&str, &str, &str)] = &[
    ("builtin:airhorn", "Airhorn", "📯"),
    ("builtin:rimshot", "Ba-Dum-Tss", "🥁"),
    ("builtin:ding", "Bell Ding", "🔔"),
    ("builtin:fanfare", "Victory", "🎺"),
    ("builtin:trombone", "Sad Trombone", "😢"),
    ("builtin:applause", "Sparkle Pop", "✨"),
];

// ---------- Pinned Messages ----------

#[derive(Serialize, sqlx::FromRow)]
pub struct PinnedMessageOut {
    pub id: String,
    pub channel_id: String,
    pub author_id: String,
    pub author: String,
    pub author_avatar_updated_at: Option<i64>,
    pub content: String,
    pub created_at: i64,
    pub pinned_at: i64,
    pub pinned_by: Option<String>,
    pub legacy_plaintext: bool,
    pub encryption_version: i64,
    pub e2ee_epoch: Option<i64>,
    pub sender_device_id: Option<String>,
}

pub async fn list_pins(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel_id): Path<String>,
    axum::extract::Query(page): axum::extract::Query<crate::pagination::CursorQuery>,
) -> ApiResult<Json<Value>> {
    let ch: Option<(String, String)> =
        sqlx::query_as("SELECT guild_id, kind FROM channels WHERE id = ?")
            .bind(&channel_id)
            .fetch_optional(&s.db)
            .await?;
    let (guild_id, kind) = ch.ok_or(ApiError::NotFound)?;
    if kind != "text" && kind != "voice" {
        return Err(ApiError::BadRequest("not a text or voice channel"));
    }
    require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;

    let rows: Vec<PinnedMessageOut> = sqlx::query_as(
        "SELECT m.id, m.channel_id, m.author_id, u.username AS author, u.avatar_updated_at AS author_avatar_updated_at,
                m.content, m.created_at, m.pinned_at, pu.username AS pinned_by,
                m.legacy_plaintext, m.encryption_version, m.e2ee_epoch, m.sender_device_id
         FROM messages m
         JOIN users u ON u.id = m.author_id
         LEFT JOIN users pu ON pu.id = m.pinned_by
         WHERE m.channel_id = ? AND m.pinned_at IS NOT NULL
         ORDER BY m.pinned_at DESC, m.id DESC",
    )
    .bind(&channel_id)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(crate::pagination::respond_maybe_paginated(
        rows,
        &page,
        50,
        200,
        |r| r.pinned_at,
        |r| r.id.as_str(),
    )?))
}

pub async fn pin_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((channel_id, msg_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    set_pin(&s, &me, &channel_id, &msg_id, true).await
}

pub async fn unpin_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((channel_id, msg_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    set_pin(&s, &me, &channel_id, &msg_id, false).await
}

async fn set_pin(
    s: &AppState,
    me: &str,
    channel_id: &str,
    msg_id: &str,
    pin: bool,
) -> ApiResult<Json<Value>> {
    let ch: Option<(String,)> = sqlx::query_as("SELECT guild_id FROM channels WHERE id = ?")
        .bind(channel_id)
        .fetch_optional(&s.db)
        .await?;
    let (guild_id,) = ch.ok_or(ApiError::NotFound)?;
    require_channel_perm(
        s,
        &guild_id,
        channel_id,
        me,
        PERM_MANAGE_MESSAGES,
        "missing Manage Messages permission",
    )
    .await?;

    let ts = if pin { Some(now()) } else { None };
    let by = if pin { Some(me) } else { None };
    let r = sqlx::query(
        "UPDATE messages SET pinned_at = ?, pinned_by = ? WHERE id = ? AND channel_id = ?",
    )
    .bind(ts)
    .bind(by)
    .bind(msg_id)
    .bind(channel_id)
    .execute(&s.db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }

    log_audit(
        s,
        &guild_id,
        me,
        if pin {
            "message.pinned"
        } else {
            "message.unpinned"
        },
        Some(msg_id),
        channel_id,
    )
    .await;
    let payload = json!({
        "channel_id": channel_id,
        "id": msg_id,
        "pinned_at": ts,
        "pinned_by": by,
    });
    broadcast_channel_viewers(s, &guild_id, channel_id, "message.pinned", &payload).await;
    Ok(Json(payload))
}

// ---------- Threads ----------

#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct ThreadOut {
    pub id: String,
    pub guild_id: String,
    pub channel_id: String,
    pub parent_message_id: String,
    pub name: String,
    pub created_by: String,
    pub created_at: i64,
    pub archived: bool,
    pub message_count: i64,
}

#[derive(sqlx::FromRow)]
struct ThreadRow {
    id: String,
    guild_id: String,
    channel_id: String,
    parent_message_id: String,
    name: String,
    created_by: String,
    created_at: i64,
    archived: i64,
    message_count: i64,
}

impl From<ThreadRow> for ThreadOut {
    fn from(r: ThreadRow) -> Self {
        Self {
            id: r.id,
            guild_id: r.guild_id,
            channel_id: r.channel_id,
            parent_message_id: r.parent_message_id,
            name: r.name,
            created_by: r.created_by,
            created_at: r.created_at,
            archived: r.archived != 0,
            message_count: r.message_count,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct ThreadMessageOut {
    pub id: String,
    pub thread_id: String,
    pub author_id: String,
    pub author: String,
    pub author_avatar_updated_at: Option<i64>,
    pub content: String,
    pub created_at: i64,
    pub legacy_plaintext: bool,
    pub encryption_version: i64,
    pub e2ee_epoch: Option<i64>,
    pub sender_device_id: Option<String>,
}

pub async fn list_threads(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel_id): Path<String>,
    axum::extract::Query(page): axum::extract::Query<crate::pagination::CursorQuery>,
) -> ApiResult<Json<Value>> {
    let ch: Option<(String,)> = sqlx::query_as("SELECT guild_id FROM channels WHERE id = ?")
        .bind(&channel_id)
        .fetch_optional(&s.db)
        .await?;
    let (guild_id,) = ch.ok_or(ApiError::NotFound)?;
    let perms = require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;
    let can_see_all_private = has_perm(perms, crate::roles::PERM_MANAGE_CHANNELS);

    let rows: Vec<ThreadRow> = if can_see_all_private {
        sqlx::query_as(
            "SELECT t.id, t.guild_id, t.channel_id, t.parent_message_id, t.name, t.created_by, t.created_at, t.archived,
                    (SELECT COUNT(*) FROM thread_messages tm WHERE tm.thread_id = t.id) AS message_count
             FROM threads t
             WHERE t.channel_id = ?
             ORDER BY t.created_at DESC, t.id DESC",
        )
        .bind(&channel_id)
        .fetch_all(&s.db)
        .await?
    } else {
        sqlx::query_as(
            "SELECT t.id, t.guild_id, t.channel_id, t.parent_message_id, t.name, t.created_by, t.created_at, t.archived,
                    (SELECT COUNT(*) FROM thread_messages tm WHERE tm.thread_id = t.id) AS message_count
             FROM threads t
             WHERE t.channel_id = ?
               AND (t.is_private = 0 OR EXISTS (SELECT 1 FROM thread_members tm WHERE tm.thread_id = t.id AND tm.user_id = ?))
             ORDER BY t.created_at DESC, t.id DESC",
        )
        .bind(&channel_id)
        .bind(&me)
        .fetch_all(&s.db)
        .await?
    };
    let items: Vec<ThreadOut> = rows.into_iter().map(ThreadOut::from).collect();
    Ok(Json(crate::pagination::respond_maybe_paginated(
        items,
        &page,
        50,
        200,
        |r| r.created_at,
        |r| r.id.as_str(),
    )?))
}

#[derive(Deserialize, Default)]
pub struct CreateThreadBody {
    name: Option<String>,
}

pub async fn open_or_create_thread(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((channel_id, msg_id)): Path<(String, String)>,
    body: String,
) -> ApiResult<Json<ThreadOut>> {
    let parsed_body: CreateThreadBody = serde_json::from_str(&body).unwrap_or_default();
    let ch: Option<(String, String)> =
        sqlx::query_as("SELECT guild_id, kind FROM channels WHERE id = ?")
            .bind(&channel_id)
            .fetch_optional(&s.db)
            .await?;
    let (guild_id, kind) = ch.ok_or(ApiError::NotFound)?;
    if kind != "text" && kind != "voice" {
        return Err(ApiError::BadRequest("not a text or voice channel"));
    }
    require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;

    // If thread already exists on this message, verify access (blocks private-thread leakage) before returning it.
    if let Some(existing) = sqlx::query_as::<_, ThreadRow>(
        "SELECT t.id, t.guild_id, t.channel_id, t.parent_message_id, t.name, t.created_by, t.created_at, t.archived,
                (SELECT COUNT(*) FROM thread_messages tm WHERE tm.thread_id = t.id) AS message_count
         FROM threads t WHERE t.parent_message_id = ? AND t.channel_id = ?",
    )
    .bind(&msg_id)
    .bind(&channel_id)
    .fetch_optional(&s.db)
    .await?
    {
        crate::threads_bots_rpc::check_thread_access(&s, &existing.id, &me, false).await?;
        return Ok(Json(ThreadOut::from(existing)));
    }

    require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        PERM_SEND_MESSAGES | PERM_CREATE_THREADS,
        "missing Create Threads permission",
    )
    .await?;
    check_not_timed_out(&s, &guild_id, &me).await?;

    let msg: Option<(String, i64)> = sqlx::query_as(
        "SELECT content, encryption_version FROM messages WHERE id = ? AND channel_id = ?",
    )
    .bind(&msg_id)
    .bind(&channel_id)
    .fetch_optional(&s.db)
    .await?;
    let (parent_content, parent_enc) = msg.ok_or(ApiError::NotFound)?;

    let custom_name = parsed_body
        .name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let name: String = match custom_name {
        Some(n) => n.chars().take(64).collect(),
        None if parent_enc > 0 => "Encrypted Thread".to_string(),
        None => {
            let trimmed = parent_content.trim();
            if trimmed.is_empty() {
                "Thread".to_string()
            } else {
                trimmed.chars().take(48).collect()
            }
        }
    };

    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO threads (id, guild_id, channel_id, parent_message_id, name, created_by, created_at, archived)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
    )
    .bind(&id)
    .bind(&guild_id)
    .bind(&channel_id)
    .bind(&msg_id)
    .bind(&name)
    .bind(&me)
    .bind(ts)
    .execute(&s.db)
    .await?;

    let out = ThreadOut {
        id,
        guild_id: guild_id.clone(),
        channel_id,
        parent_message_id: msg_id,
        name,
        created_by: me,
        created_at: ts,
        archived: false,
        message_count: 0,
    };
    broadcast_channel_viewers(&s, &guild_id, &out.channel_id, "thread.created", &out).await;
    Ok(Json(out))
}

pub async fn list_thread_messages(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(thread_id): Path<String>,
) -> ApiResult<Json<Vec<ThreadMessageOut>>> {
    let t: Option<(String, String)> =
        sqlx::query_as("SELECT guild_id, channel_id FROM threads WHERE id = ?")
            .bind(&thread_id)
            .fetch_optional(&s.db)
            .await?;
    let (guild_id, channel_id) = t.ok_or(ApiError::NotFound)?;
    require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;
    crate::threads_bots_rpc::check_thread_access(&s, &thread_id, &me, false).await?;

    let rows: Vec<ThreadMessageOut> = sqlx::query_as(
        "SELECT tm.id, tm.thread_id, tm.author_id, u.username AS author, u.avatar_updated_at AS author_avatar_updated_at,
                tm.content, tm.created_at, tm.legacy_plaintext, tm.encryption_version, tm.e2ee_epoch, tm.sender_device_id
         FROM thread_messages tm
         JOIN users u ON u.id = tm.author_id
         WHERE tm.thread_id = ?
         ORDER BY tm.created_at ASC, tm.rowid ASC LIMIT 200",
    )
    .bind(&thread_id)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct ThreadMsgBody {
    content: String,
    #[serde(default)]
    encryption_version: i64,
    #[serde(default)]
    e2ee_epoch: Option<i64>,
    #[serde(default)]
    sender_device_id: Option<String>,
}

pub async fn post_thread_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
    Path(thread_id): Path<String>,
    Json(b): Json<ThreadMsgBody>,
) -> ApiResult<Json<ThreadMessageOut>> {
    crate::threads_bots_rpc::check_thread_access(&s, &thread_id, &me, true).await?;
    let scope_key = format!("thread_msg:{thread_id}");
    let idemp_key = match s.idempotency.begin(&me, &scope_key, &headers).await? {
        crate::unreads::IdempCheck::Cached(v) => {
            let cached: ThreadMessageOut =
                serde_json::from_value(v).map_err(|e| ApiError::Internal(e.to_string()))?;
            return Ok(Json(cached));
        }
        crate::unreads::IdempCheck::Proceed(k) => Some(k),
        crate::unreads::IdempCheck::NoKey => None,
    };
    let res = post_thread_message_inner(&s, &me, thread_id, b).await;
    if let Some(ref k) = idemp_key {
        match &res {
            Ok(msg) => s.idempotency.complete(&me, &scope_key, k, msg).await,
            Err(_) => s.idempotency.abort(&me, &scope_key, k).await,
        }
    }
    Ok(Json(res?))
}

async fn post_thread_message_inner(
    s: &AppState,
    me: &str,
    thread_id: String,
    b: ThreadMsgBody,
) -> ApiResult<ThreadMessageOut> {
    let t: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT guild_id, channel_id, parent_message_id, is_private FROM threads WHERE id = ?",
    )
    .bind(&thread_id)
    .fetch_optional(&s.db)
    .await?;
    let (guild_id, channel_id, parent_message_id, is_private_flag) = t.ok_or(ApiError::NotFound)?;
    let is_private = is_private_flag != 0;
    s.action_limiter.check_message(me)?;
    let perms = require_channel_perm(
        s,
        &guild_id,
        &channel_id,
        me,
        PERM_SEND_MESSAGES,
        "missing Send Messages permission",
    )
    .await?;
    check_not_timed_out(s, &guild_id, me).await?;
    crate::governance::check_verification_level(s, &guild_id, me, perms).await?;

    let is_enc: bool = sqlx::query_scalar::<_, i64>("SELECT is_encrypted FROM guilds WHERE id = ?")
        .bind(&guild_id)
        .fetch_optional(&s.db)
        .await?
        .is_some_and(|v| v != 0);

    let content = b.content.trim();
    if is_enc {
        if b.encryption_version != 1 {
            return Err(ApiError::BadRequest(
                "encrypted server requires PQ-E2EE thread envelope",
            ));
        }
        if content.is_empty() || content.len() > 24_000 {
            return Err(ApiError::BadRequest(
                "invalid encrypted thread message size",
            ));
        }
    } else {
        if content.is_empty() || content.len() > 4000 {
            return Err(ApiError::BadRequest("message must be 1-4000 characters"));
        }
        let parsed = crate::parser::parse_mentions(content);
        if parsed.mentions_everyone_or_here() && !has_perm(perms, PERM_MENTION_EVERYONE) {
            return Err(ApiError::Forbidden("missing Mention Everyone permission"));
        }
        crate::server_pro::check_automod(s, &guild_id, me, content).await?;
    }
    let id = new_id();
    let ts = now();
    let enc_ver = if is_enc {
        1
    } else {
        b.encryption_version.clamp(0, 1)
    };
    let e2ee_epoch = if enc_ver > 0 { b.e2ee_epoch } else { None };
    let sender_device_id = if enc_ver > 0 {
        b.sender_device_id
    } else {
        None
    };
    let mut tx = crate::e2ee::message_write(
        s,
        me,
        &channel_id,
        enc_ver > 0,
        e2ee_epoch,
        sender_device_id.as_deref(),
        content,
    )
    .await?;
    sqlx::query(
        "INSERT INTO thread_messages (id, thread_id, author_id, content, created_at, encryption_version, e2ee_epoch, sender_device_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&thread_id)
    .bind(me)
    .bind(content)
    .bind(ts)
    .bind(enc_ver)
    .bind(e2ee_epoch)
    .bind(&sender_device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE threads SET last_activity_at = ? WHERE id = ?")
        .bind(ts)
        .bind(&thread_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let (author, avatar_updated_at): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(me)
            .fetch_one(&s.db)
            .await?;
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM thread_messages WHERE thread_id = ?")
            .bind(&thread_id)
            .fetch_one(&s.db)
            .await?;

    let out = ThreadMessageOut {
        id,
        thread_id: thread_id.clone(),
        author_id: me.to_string(),
        author,
        author_avatar_updated_at: avatar_updated_at,
        content: content.to_string(),
        created_at: ts,
        legacy_plaintext: false,
        encryption_version: enc_ver,
        e2ee_epoch,
        sender_device_id,
    };
    let mentions = if enc_ver == 0 {
        crate::parser::resolve_guild_mentions(s, &guild_id, content)
            .await
            .unwrap_or_default()
    } else {
        crate::parser::ResolvedGuildMentions::default()
    };
    let hidden: bool = sqlx::query_scalar("SELECT hide_members OR EXISTS(SELECT 1 FROM guild_members WHERE guild_id = ?1 AND hidden) FROM guilds WHERE id = ?1")
        .bind(&guild_id)
        .fetch_optional(&s.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
    if is_private {
        // C09: Strictly scope private thread broadcasts to thread members + channel moderators.
        let members: std::collections::HashSet<String> = sqlx::query_scalar::<_, String>(
            "SELECT user_id FROM thread_members WHERE thread_id = ?",
        )
        .bind(&thread_id)
        .fetch_all(&s.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
        let viewers = crate::roles::connected_channel_viewers(s, &guild_id, &channel_id).await;
        for (uid, can_manage) in viewers {
            if !can_manage && !members.contains(&uid) {
                continue;
            }
            let scoped_mentions: Vec<&str> = if can_manage {
                mentions
                    .mentioned_user_ids
                    .iter()
                    .map(String::as_str)
                    .collect()
            } else if mentions.mentioned_user_ids.iter().any(|m| m == &uid) {
                vec![uid.as_str()]
            } else {
                Vec::new()
            };
            s.hub
                .send(
                    &uid,
                    "thread.message",
                    &json!({
                        "guild_id": guild_id,
                        "channel_id": channel_id,
                        "thread_id": thread_id,
                        "parent_message_id": parent_message_id,
                        "message_count": count,
                        "mentioned_user_ids": scoped_mentions,
                        "mentions_everyone": false,
                        "message": out,
                    }),
                )
                .await;
        }
    } else if !hidden {
        broadcast_channel_viewers(
            s,
            &guild_id,
            &channel_id,
            "thread.message",
            &json!({
                "guild_id": guild_id,
                "channel_id": channel_id,
                "thread_id": thread_id,
                "parent_message_id": parent_message_id,
                "message_count": count,
                "mentioned_user_ids": mentions.mentioned_user_ids,
                "mentions_everyone": mentions.mentions_everyone,
                "message": out,
            }),
        )
        .await;
    } else {
        let viewers = crate::roles::connected_channel_viewers(s, &guild_id, &channel_id).await;
        for (uid, can_manage) in viewers {
            let scoped_mentions: Vec<&str> = if can_manage {
                mentions
                    .mentioned_user_ids
                    .iter()
                    .map(String::as_str)
                    .collect()
            } else if mentions.mentioned_user_ids.iter().any(|m| m == &uid) {
                vec![uid.as_str()]
            } else {
                Vec::new()
            };
            s.hub
                .send(
                    &uid,
                    "thread.message",
                    &json!({
                        "guild_id": guild_id,
                        "channel_id": channel_id,
                        "thread_id": thread_id,
                        "parent_message_id": parent_message_id,
                        "message_count": count,
                        "mentioned_user_ids": scoped_mentions,
                        "mentions_everyone": mentions.mentions_everyone,
                        "message": out,
                    }),
                )
                .await;
        }
    }
    if !is_private {
        s.push
            .channel(&guild_id, &channel_id, me, &parent_message_id, mentions);
    }
    Ok(out)
}

// ---------- Custom Server Emojis ----------

#[derive(Serialize, sqlx::FromRow)]
pub struct GuildEmojiOut {
    pub id: String,
    pub guild_id: String,
    pub name: String,
    pub mime: String,
    pub created_at: i64,
}

fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        Some("image/gif")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn emoji_path(s: &AppState, id: &str) -> PathBuf {
    PathBuf::from(&s.config.upload_dir).join("emojis").join(id)
}

pub async fn list_emojis(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Vec<GuildEmojiOut>>> {
    if effective_permissions(&s, &guild, &me).await?.is_none() {
        return Err(ApiError::Forbidden("not a member"));
    }
    let rows: Vec<GuildEmojiOut> = sqlx::query_as(
        "SELECT id, guild_id, name, mime, created_at FROM guild_emojis WHERE guild_id = ? ORDER BY created_at ASC",
    )
    .bind(&guild)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows))
}

async fn require_manage_expressions(s: &AppState, guild: &str, me: &str) -> ApiResult<()> {
    let perms = effective_permissions(s, guild, me)
        .await?
        .ok_or(ApiError::Forbidden("not a member"))?;
    if !has_perm(perms, PERM_MANAGE_SERVER) && !has_perm(perms, PERM_MANAGE_EXPRESSIONS) {
        return Err(ApiError::Forbidden(
            "missing Manage Expressions or Manage Server permission",
        ));
    }
    Ok(())
}

pub async fn upload_emoji(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    mut mp: Multipart,
) -> ApiResult<Json<GuildEmojiOut>> {
    require_manage_expressions(&s, &guild, &me).await?;
    let mut name: Option<String> = None;
    let mut data: Option<Vec<u8>> = None;
    while let Some(field) = mp
        .next_field()
        .await
        .map_err(|_| ApiError::BadRequest("invalid multipart body"))?
    {
        match field.name() {
            Some("name") => {
                name = Some(
                    field
                        .text()
                        .await
                        .map_err(|_| ApiError::BadRequest("invalid name"))?,
                );
            }
            Some("file") => {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| ApiError::BadRequest("invalid file"))?;
                if bytes.is_empty() || bytes.len() > MAX_EMOJI_BYTES {
                    return Err(ApiError::BadRequest("emoji image must be under 512 KiB"));
                }
                data = Some(bytes.to_vec());
            }
            _ => {}
        }
    }
    let raw_name = name.unwrap_or_default();
    let clean_name = raw_name.trim().trim_matches(':');
    if !(2..=32).contains(&clean_name.len())
        || !clean_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(ApiError::BadRequest(
            "emoji name must be 2-32 ASCII letters, digits, or underscores",
        ));
    }
    let bytes = data.ok_or(ApiError::BadRequest("missing emoji file"))?;
    let mime = detect_image_mime(&bytes).ok_or(ApiError::BadRequest(
        "emoji must be PNG, JPEG, GIF, or WebP",
    ))?;

    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM guild_emojis WHERE guild_id = ?")
        .bind(&guild)
        .fetch_one(&s.db)
        .await?;
    if count >= 100 {
        return Err(ApiError::BadRequest("server emoji limit (100) reached"));
    }

    let id = new_id();
    let ts = now();
    let path = emoji_path(&s, &id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;
    }
    tokio::fs::write(&path, &bytes)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    let res = sqlx::query(
        "INSERT INTO guild_emojis (id, guild_id, name, mime, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&guild)
    .bind(clean_name)
    .bind(mime)
    .bind(&me)
    .bind(ts)
    .execute(&s.db)
    .await;
    if let Err(e) = res {
        let _ = tokio::fs::remove_file(&path).await;
        if let sqlx::Error::Database(ref db_e) = e
            && db_e.is_unique_violation()
        {
            return Err(ApiError::Conflict(
                "an emoji with that name already exists in this server",
            ));
        }
        return Err(e.into());
    }

    let out = GuildEmojiOut {
        id,
        guild_id: guild.clone(),
        name: clean_name.to_string(),
        mime: mime.to_string(),
        created_at: ts,
    };
    log_audit(
        &s,
        &guild,
        &me,
        "emoji.created",
        Some(&out.id),
        &format!(":{clean_name}:"),
    )
    .await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.emojis_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(out))
}

pub async fn delete_emoji(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, emoji_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    require_manage_expressions(&s, &guild, &me).await?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT name FROM guild_emojis WHERE id = ? AND guild_id = ?")
            .bind(&emoji_id)
            .bind(&guild)
            .fetch_optional(&s.db)
            .await?;
    let (name,) = row.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM guild_emojis WHERE id = ?")
        .bind(&emoji_id)
        .execute(&s.db)
        .await?;
    let _ = tokio::fs::remove_file(emoji_path(&s, &emoji_id)).await;
    log_audit(
        &s,
        &guild,
        &me,
        "emoji.deleted",
        Some(&emoji_id),
        &format!(":{name}:"),
    )
    .await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.emojis_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

pub async fn get_emoji(
    State(s): State<AppState>,
    Path(emoji_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let row: Option<(String,)> = sqlx::query_as("SELECT mime FROM guild_emojis WHERE id = ?")
        .bind(&emoji_id)
        .fetch_optional(&s.db)
        .await?;
    let (mime,) = row.ok_or(ApiError::NotFound)?;
    let bytes = tokio::fs::read(emoji_path(&s, &emoji_id))
        .await
        .map_err(|_| ApiError::NotFound)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&mime).unwrap_or(HeaderValue::from_static("image/png")),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=604800"),
    );
    Ok((headers, bytes))
}

// ---------- Server Soundboard ----------

#[derive(Serialize, Clone)]
pub struct SoundOut {
    pub id: String,
    pub guild_id: Option<String>,
    pub name: String,
    pub emoji: String,
    pub builtin: bool,
}

#[derive(sqlx::FromRow)]
struct GuildSoundRow {
    id: String,
    guild_id: String,
    name: String,
    emoji: String,
}

fn detect_audio_mime(bytes: &[u8], fallback_name: &str) -> Option<&'static str> {
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WAVE" {
        Some("audio/wav")
    } else if bytes.len() >= 4 && bytes.starts_with(b"OggS") {
        Some("audio/ogg")
    } else if bytes.len() >= 4 && bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Some("audio/webm")
    } else if (bytes.len() >= 3
        && (bytes.starts_with(b"ID3") || (bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0)))
        || fallback_name.to_ascii_lowercase().ends_with(".mp3")
    {
        Some("audio/mpeg")
    } else {
        None
    }
}

fn sound_path(s: &AppState, id: &str) -> PathBuf {
    PathBuf::from(&s.config.upload_dir).join("sounds").join(id)
}

pub async fn list_sounds(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Vec<SoundOut>>> {
    if effective_permissions(&s, &guild, &me).await?.is_none() {
        return Err(ApiError::Forbidden("not a member"));
    }
    let mut out: Vec<SoundOut> = BUILTIN_SOUNDS
        .iter()
        .map(|(id, name, emoji)| SoundOut {
            id: (*id).to_string(),
            guild_id: None,
            name: (*name).to_string(),
            emoji: (*emoji).to_string(),
            builtin: true,
        })
        .collect();
    let custom: Vec<GuildSoundRow> = sqlx::query_as(
        "SELECT id, guild_id, name, emoji FROM guild_sounds WHERE guild_id = ? ORDER BY created_at ASC",
    )
    .bind(&guild)
    .fetch_all(&s.db)
    .await?;
    out.extend(custom.into_iter().map(|r| SoundOut {
        id: r.id,
        guild_id: Some(r.guild_id),
        name: r.name,
        emoji: r.emoji,
        builtin: false,
    }));
    Ok(Json(out))
}

pub async fn upload_sound(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    mut mp: Multipart,
) -> ApiResult<Json<SoundOut>> {
    require_manage_expressions(&s, &guild, &me).await?;
    let mut name: Option<String> = None;
    let mut emoji: Option<String> = None;
    let mut filename = String::new();
    let mut data: Option<Vec<u8>> = None;
    while let Some(field) = mp
        .next_field()
        .await
        .map_err(|_| ApiError::BadRequest("invalid multipart"))?
    {
        match field.name() {
            Some("name") => {
                name = Some(
                    field
                        .text()
                        .await
                        .map_err(|_| ApiError::BadRequest("invalid name"))?,
                )
            }
            Some("emoji") => {
                emoji = Some(
                    field
                        .text()
                        .await
                        .map_err(|_| ApiError::BadRequest("invalid emoji"))?,
                )
            }
            Some("file") => {
                filename = field.file_name().unwrap_or_default().to_string();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| ApiError::BadRequest("invalid file"))?;
                if bytes.is_empty() || bytes.len() > MAX_SOUND_BYTES {
                    return Err(ApiError::BadRequest("sound clip must be under 2 MiB"));
                }
                data = Some(bytes.to_vec());
            }
            _ => {}
        }
    }
    let clean_name = name.unwrap_or_default().trim().to_string();
    if clean_name.is_empty() || clean_name.len() > 32 {
        return Err(ApiError::BadRequest("sound name must be 1-32 characters"));
    }
    let clean_emoji = emoji
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty() && e.chars().count() <= 8)
        .unwrap_or("🔊")
        .to_string();
    let bytes = data.ok_or(ApiError::BadRequest("missing audio file"))?;
    let mime = detect_audio_mime(&bytes, &filename).ok_or(ApiError::BadRequest(
        "sound must be MP3, WAV, OGG, or WebM audio",
    ))?;

    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM guild_sounds WHERE guild_id = ?")
        .bind(&guild)
        .fetch_one(&s.db)
        .await?;
    if count >= 40 {
        return Err(ApiError::BadRequest("server soundboard limit (40) reached"));
    }

    let id = new_id();
    let path = sound_path(&s, &id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;
    }
    tokio::fs::write(&path, &bytes)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    sqlx::query(
        "INSERT INTO guild_sounds (id, guild_id, name, emoji, mime, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&guild)
    .bind(&clean_name)
    .bind(&clean_emoji)
    .bind(mime)
    .bind(&me)
    .bind(now())
    .execute(&s.db)
    .await?;

    let out = SoundOut {
        id: id.clone(),
        guild_id: Some(guild.clone()),
        name: clean_name.clone(),
        emoji: clean_emoji,
        builtin: false,
    };
    log_audit(
        &s,
        &guild,
        &me,
        "soundboard.created",
        Some(&id),
        &clean_name,
    )
    .await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.sounds_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(out))
}

pub async fn delete_sound(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, sound_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    require_manage_expressions(&s, &guild, &me).await?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT name FROM guild_sounds WHERE id = ? AND guild_id = ?")
            .bind(&sound_id)
            .bind(&guild)
            .fetch_optional(&s.db)
            .await?;
    let (name,) = row.ok_or(ApiError::NotFound)?;
    sqlx::query("DELETE FROM guild_sounds WHERE id = ?")
        .bind(&sound_id)
        .execute(&s.db)
        .await?;
    let _ = tokio::fs::remove_file(sound_path(&s, &sound_id)).await;
    log_audit(
        &s,
        &guild,
        &me,
        "soundboard.deleted",
        Some(&sound_id),
        &name,
    )
    .await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.sounds_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

pub async fn get_sound(
    State(s): State<AppState>,
    Path(sound_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let row: Option<(String,)> = sqlx::query_as("SELECT mime FROM guild_sounds WHERE id = ?")
        .bind(&sound_id)
        .fetch_optional(&s.db)
        .await?;
    let (mime,) = row.ok_or(ApiError::NotFound)?;
    let bytes = tokio::fs::read(sound_path(&s, &sound_id))
        .await
        .map_err(|_| ApiError::NotFound)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&mime).unwrap_or(HeaderValue::from_static("audio/mpeg")),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=604800"),
    );
    Ok((headers, bytes))
}

#[derive(Deserialize)]
pub struct PlaySoundBody {
    sound_id: String,
}

pub async fn play_sound(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<PlaySoundBody>,
) -> ApiResult<Json<Value>> {
    check_not_timed_out(&s, &guild, &me).await?;

    let vs = s
        .hub
        .voice_get(&me)
        .await
        .filter(|v| v.guild_id == guild)
        .ok_or(ApiError::BadRequest(
            "join a voice channel in this server to play soundboard clips",
        ))?;
    require_channel_perm(
        &s,
        &guild,
        &vs.channel_id,
        &me,
        PERM_USE_SOUNDBOARD | PERM_VOICE_SPEAK,
        "missing Use Soundboard permission in this channel",
    )
    .await?;
    if vs.server_muted || vs.server_deafened {
        return Err(ApiError::Forbidden(
            "cannot play soundboard while server muted or deafened",
        ));
    }
    if !s.hub.check_sound_cooldown(&me, now(), 2).await {
        return Err(ApiError::BadRequest(
            "please wait a moment before playing another sound",
        ));
    }

    let (sound_name, sound_emoji, builtin) = if let Some(&(_, name, emoji)) =
        BUILTIN_SOUNDS.iter().find(|(id, _, _)| *id == b.sound_id)
    {
        (name.to_string(), emoji.to_string(), true)
    } else {
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT name, emoji FROM guild_sounds WHERE id = ? AND guild_id = ?")
                .bind(&b.sound_id)
                .bind(&guild)
                .fetch_optional(&s.db)
                .await?;
        let (name, emoji) = row.ok_or(ApiError::NotFound)?;
        (name, emoji, false)
    };

    let listeners = s.hub.voice_in_channel(&vs.channel_id).await;
    let payload = json!({
        "guild_id": guild,
        "channel_id": vs.channel_id,
        "sound_id": b.sound_id,
        "name": sound_name,
        "emoji": sound_emoji,
        "builtin": builtin,
        "by_id": me,
        "by_username": vs.username,
    });
    for peer in listeners {
        if !peer.server_deafened && !peer.self_deafened {
            s.hub
                .send(&peer.user_id, "voice.soundboard_play", &payload)
                .await;
        }
    }
    Ok(Json(payload))
}

// ---------- TeamSpeak-style Poke ----------

#[derive(Deserialize)]
pub struct PokeBody {
    #[serde(default)]
    message: String,
    guild_id: Option<String>,
}

pub async fn poke_user(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(target): Path<String>,
    Json(b): Json<PokeBody>,
) -> ApiResult<Json<Value>> {
    if target == me {
        return Err(ApiError::BadRequest("cannot poke yourself"));
    }
    if crate::dm::is_blocked_either(&s, &me, &target).await? {
        return Err(ApiError::Forbidden("cannot poke this user"));
    }

    // Must be accepted friends OR share a guild where caller has POKE_MEMBERS permission.
    let friends = crate::dm::are_friends(&s, &me, &target).await?;
    if !friends {
        let mut allowed = false;
        if let Some(ref gid) = b.guild_id {
            if crate::api::can_list_members(&s, gid, &me)
                .await
                .unwrap_or(false)
            {
                let target_in: Option<(i64,)> = sqlx::query_as(
                    "SELECT 1 FROM guild_members WHERE guild_id = ? AND user_id = ?",
                )
                .bind(gid)
                .bind(&target)
                .fetch_optional(&s.db)
                .await?;
                if target_in.is_some()
                    && let Some(perms) = effective_permissions(&s, gid, &me).await?
                    && has_perm(perms, PERM_POKE_MEMBERS)
                {
                    check_not_timed_out(&s, gid, &me).await?;
                    allowed = true;
                }
            }
        } else {
            let shared: Vec<(String,)> = sqlx::query_as(
                "SELECT m1.guild_id FROM guild_members m1
                 JOIN guild_members m2 ON m2.guild_id = m1.guild_id
                 WHERE m1.user_id = ? AND m2.user_id = ?",
            )
            .bind(&me)
            .bind(&target)
            .fetch_all(&s.db)
            .await?;
            for (gid,) in shared {
                if crate::api::can_list_members(&s, &gid, &me)
                    .await
                    .unwrap_or(false)
                    && let Some(perms) = effective_permissions(&s, &gid, &me).await?
                    && has_perm(perms, PERM_POKE_MEMBERS)
                    && check_not_timed_out(&s, &gid, &me).await.is_ok()
                {
                    allowed = true;
                    break;
                }
            }
        }
        if !allowed {
            return Err(ApiError::Forbidden("missing permission to poke this user"));
        }
    }

    if !s.hub.is_connected(&target).await {
        return Err(ApiError::BadRequest("user is currently offline"));
    }
    if !s.hub.check_poke_cooldown(&me, &target, now(), 5).await {
        return Err(ApiError::BadRequest(
            "please wait 5 seconds before poking this user again",
        ));
    }

    let msg = b.message.trim();
    if msg.chars().count() > 140 {
        return Err(ApiError::BadRequest(
            "poke message must be at most 140 characters",
        ));
    }
    let clean_msg = if msg.is_empty() {
        "Hey! Check Tiscord."
    } else {
        msg
    };

    let (from_name, from_avatar): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(&me)
            .fetch_one(&s.db)
            .await?;

    let payload = json!({
        "id": new_id(),
        "from_id": me,
        "from_username": from_name,
        "from_avatar_updated_at": from_avatar,
        "guild_id": b.guild_id,
        "message": clean_msg,
        "created_at": now(),
    });
    s.hub.send(&target, "user.poke", &payload).await;
    Ok(Json(json!({ "poked": true })))
}

// ---------- TeamSpeak-style Whisper Lists ----------

#[derive(Deserialize)]
pub struct WhisperStartBody {
    #[serde(default)]
    target_user_ids: Vec<String>,
    #[serde(default)]
    target_channel_ids: Vec<String>,
}

pub async fn whisper_start(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<WhisperStartBody>,
) -> ApiResult<Json<Value>> {
    s.config.media.require_default()?;
    if sqlx::query_scalar::<_, bool>("SELECT is_encrypted FROM guilds WHERE id = ?")
        .bind(&guild)
        .fetch_one(&s.db)
        .await?
    {
        return Err(ApiError::Forbidden(
            "whispers are disabled in encrypted servers",
        ));
    }
    require_perm(
        &s,
        &guild,
        &me,
        PERM_VOICE_SPEAK,
        "missing Speak permission to whisper",
    )
    .await?;
    check_not_timed_out(&s, &guild, &me).await?;

    let (srv_muted, srv_deaf): (i64, i64) = sqlx::query_as(
        "SELECT server_muted, server_deafened FROM guild_members WHERE guild_id = ? AND user_id = ?",
    )
    .bind(&guild)
    .bind(&me)
    .fetch_one(&s.db)
    .await?;
    if srv_muted != 0 || srv_deaf != 0 {
        return Err(ApiError::Forbidden(
            "cannot whisper while server muted or deafened",
        ));
    }

    if b.target_user_ids.len() > 64 || b.target_channel_ids.len() > 64 {
        return Err(ApiError::BadRequest("too many whisper targets (max 64)"));
    }

    // Collect deduplicated recipient user IDs inside this guild.
    let mut recipients: HashSet<String> = HashSet::new();
    if !b.target_user_ids.is_empty() {
        let can_list = crate::api::can_list_members(&s, &guild, &me).await?;
        for uid in b.target_user_ids {
            if uid == me {
                continue;
            }
            if !can_list && !crate::dm::are_friends(&s, &me, &uid).await? {
                continue;
            }
            let ok: Option<(i64,)> =
                sqlx::query_as("SELECT 1 FROM guild_members WHERE guild_id = ? AND user_id = ?")
                    .bind(&guild)
                    .bind(&uid)
                    .fetch_optional(&s.db)
                    .await?;
            if ok.is_some() && s.hub.is_connected(&uid).await {
                recipients.insert(uid);
            }
        }
    }
    if !b.target_channel_ids.is_empty() {
        let mut allowed_channels: HashSet<String> = HashSet::new();
        for cid in b.target_channel_ids {
            let is_voice: Option<(String,)> =
                sqlx::query_as("SELECT kind FROM channels WHERE id = ? AND guild_id = ?")
                    .bind(&cid)
                    .bind(&guild)
                    .fetch_optional(&s.db)
                    .await?;
            if is_voice.as_ref().map(|(k,)| k.as_str()) != Some("voice") {
                continue;
            }
            if crate::roles::effective_channel_permissions(&s, &guild, &cid, &me)
                .await?
                .is_some_and(|p| has_perm(p, PERM_VIEW_CHANNEL | PERM_VOICE_SPEAK))
            {
                allowed_channels.insert(cid);
            }
        }
        for vs in s.hub.voice_in_guild(&guild).await {
            if vs.user_id != me
                && allowed_channels.contains(&vs.channel_id)
                && !vs.server_deafened
                && !vs.self_deafened
            {
                recipients.insert(vs.user_id);
            }
        }
    }
    if recipients.is_empty() {
        return Err(ApiError::BadRequest("no online whisper targets found"));
    }

    let (from_name,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
        .bind(&me)
        .fetch_one(&s.db)
        .await?;

    let room = format!("whisper-{guild}-{me}");
    let sender_token =
        AccessToken::with_api_key(&s.config.media.default.key, &s.config.media.default.secret)
            .with_identity(&me)
            .with_name(&from_name)
            .with_grants(VideoGrants {
                room_join: true,
                room: room.clone(),
                can_publish: Some(true),
                can_subscribe: Some(false),
                can_publish_data: Some(false),
                ..Default::default()
            })
            .with_ttl(std::time::Duration::from_secs(15 * 60))
            .to_jwt()
            .map_err(|e| ApiError::Internal(e.to_string()))?;

    let target_list: Vec<String> = recipients.into_iter().collect();
    if let Some((old_guild, old_targets)) = s
        .hub
        .set_whisper(&me, guild.clone(), target_list.clone())
        .await
    {
        for old_uid in old_targets {
            s.hub
                .send(
                    &old_uid,
                    "voice.whisper_stop",
                    json!({ "guild_id": old_guild, "from_id": me }),
                )
                .await;
        }
    }

    for uid in &target_list {
        let Ok(recv_token) =
            AccessToken::with_api_key(&s.config.media.default.key, &s.config.media.default.secret)
                .with_identity(uid)
                .with_grants(VideoGrants {
                    room_join: true,
                    room: room.clone(),
                    can_publish: Some(false),
                    can_subscribe: Some(true),
                    can_publish_data: Some(false),
                    ..Default::default()
                })
                .with_ttl(std::time::Duration::from_secs(15 * 60))
                .to_jwt()
        else {
            continue;
        };
        s.hub
            .send(
                uid,
                "voice.whisper_start",
                json!({
                    "guild_id": guild,
                    "from_id": me,
                    "from_username": from_name,
                    "room": room,
                    "url": s.config.media.default.public_url,
                    "token": recv_token,
                }),
            )
            .await;
    }

    Ok(Json(json!({
        "url": s.config.media.default.public_url,
        "token": sender_token,
        "room": room,
        "recipient_count": target_list.len(),
    })))
}

pub async fn whisper_stop(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Value>> {
    if let Some((old_guild, targets)) = s.hub.clear_whisper(&me).await {
        for uid in targets {
            s.hub
                .send(
                    &uid,
                    "voice.whisper_stop",
                    json!({ "guild_id": old_guild, "from_id": me }),
                )
                .await;
        }
    }
    let _ = guild;
    Ok(Json(json!({ "stopped": true })))
}

// ---------- AFK Auto-Move ----------

pub async fn move_self_afk(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Value>> {
    if effective_permissions(&s, &guild, &me).await?.is_none() {
        return Err(ApiError::Forbidden("not a member"));
    }
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT afk_channel_id FROM guilds WHERE id = ?")
            .bind(&guild)
            .fetch_optional(&s.db)
            .await?;
    let Some((Some(afk_cid),)) = row else {
        return Ok(Json(json!({ "moved": false })));
    };
    let ch: Option<(String, String)> =
        sqlx::query_as("SELECT name, kind FROM channels WHERE id = ? AND guild_id = ?")
            .bind(&afk_cid)
            .bind(&guild)
            .fetch_optional(&s.db)
            .await?;
    let Some((afk_name, kind)) = ch else {
        return Ok(Json(json!({ "moved": false })));
    };
    if kind != "voice" {
        return Ok(Json(json!({ "moved": false })));
    }
    if !crate::roles::effective_channel_permissions(&s, &guild, &afk_cid, &me)
        .await?
        .is_some_and(|p| has_perm(p, PERM_VIEW_CHANNEL | crate::roles::PERM_VOICE_CONNECT))
    {
        return Ok(Json(json!({ "moved": false })));
    }
    s.hub
        .send(
            &me,
            "voice.moved",
            json!({ "guild_id": guild, "channel_id": afk_cid, "channel_name": afk_name, "afk": true }),
        )
        .await;
    Ok(Json(
        json!({ "moved": true, "channel_id": afk_cid, "channel_name": afk_name }),
    ))
}
