//! First-class Bot Accounts (`users.is_bot = 1`) with `Authorization: Bot <token>` authentication:
//! - `GET /api/bots`: list bots owned by the authenticated user
//! - `POST /api/bots`: create a bot user + return one-time `tbot_<id>.<secret>` token
//! - `POST /api/bots/{id}/regenerate-token`: rotate bot token hash
//! - `DELETE /api/bots/{id}`: delete bot account
//! - `POST /api/bots/{id}/invite`: add bot into a non-encrypted server where caller holds `PERM_MANAGE_SERVER`

use axum::{
    Json,
    extract::{Path, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tiscord_crypto::{b64u_encode, random_bytes};

use crate::{
    AppState,
    auth::{AuthUser, hash_bot_token},
    error::{ApiError, ApiResult},
    new_id, now,
};

pub const MAX_BOTS_PER_USER: i64 = 10;

#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct BotOut {
    pub id: String,
    pub username: String,
    pub owner_id: String,
    pub avatar_updated_at: Option<i64>,
    pub bio: Option<String>,
    pub created_at: i64,
}

fn generate_bot_token(bot_id: &str) -> ApiResult<(String, String)> {
    let entropy = random_bytes::<24>().map_err(|e| ApiError::Internal(e.to_string()))?;
    let secret = b64u_encode(&entropy);
    let raw = format!("tbot_{bot_id}.{secret}");
    let hash = hash_bot_token(&raw);
    Ok((raw, hash))
}

pub(crate) async fn ensure_human_caller(s: &AppState, user_id: &str) -> ApiResult<()> {
    let is_bot: i64 = sqlx::query_scalar("SELECT is_bot FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if is_bot != 0 {
        return Err(ApiError::Forbidden(
            "this operation requires a human account",
        ));
    }
    Ok(())
}

pub async fn list_my_bots(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Vec<BotOut>>> {
    ensure_human_caller(&s, &me).await?;
    let rows: Vec<BotOut> = sqlx::query_as(
        "SELECT id, username, bot_owner_id AS owner_id, avatar_updated_at, bio, created_at
         FROM users
         WHERE is_bot = 1 AND bot_owner_id = ?
         ORDER BY created_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateBotBody {
    pub username: String,
    #[serde(default)]
    pub bio: Option<String>,
}

pub async fn create_bot(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<CreateBotBody>,
) -> ApiResult<Json<Value>> {
    ensure_human_caller(&s, &me).await?;

    let username = b.username.trim();
    if username.len() < 2
        || username.len() > 32
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ApiError::BadRequest(
            "bot username must be 2-32 ASCII letters, digits, '_', '-', or '.'",
        ));
    }

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_bot = 1 AND bot_owner_id = ?")
            .bind(&me)
            .fetch_one(&s.db)
            .await?;
    if count >= MAX_BOTS_PER_USER {
        return Err(ApiError::BadRequest("maximum of 10 bots per user reached"));
    }

    let bio = b
        .bio
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(300).collect::<String>());

    let id = new_id();
    let created_at = now();
    let (raw_token, token_hash) = generate_bot_token(&id)?;

    let res = sqlx::query(
        "INSERT INTO users (id, username, password_hash, bio, is_bot, bot_owner_id, bot_token_hash, created_at)
         VALUES (?, ?, '!bot', ?, 1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(username)
    .bind(&bio)
    .bind(&me)
    .bind(&token_hash)
    .bind(created_at)
    .execute(&s.db)
    .await;

    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::Conflict("username is already taken"));
        }
        return Err(e.into());
    }

    let bot = BotOut {
        id,
        username: username.to_string(),
        owner_id: me,
        avatar_updated_at: None,
        bio,
        created_at,
    };
    Ok(Json(json!({
        "bot": bot,
        "token": raw_token,
    })))
}

pub async fn regenerate_bot_token(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(bot_id): Path<String>,
) -> ApiResult<Json<Value>> {
    ensure_human_caller(&s, &me).await?;
    let owner: Option<(Option<String>,)> =
        sqlx::query_as("SELECT bot_owner_id FROM users WHERE id = ? AND is_bot = 1")
            .bind(&bot_id)
            .fetch_optional(&s.db)
            .await?;
    let (owner_id,) = owner.ok_or(ApiError::NotFound)?;
    if owner_id.as_deref() != Some(me.as_str()) {
        return Err(ApiError::Forbidden("you do not own this bot"));
    }

    let (raw_token, token_hash) = generate_bot_token(&bot_id)?;
    sqlx::query("UPDATE users SET bot_token_hash = ? WHERE id = ? AND bot_owner_id IS NOT NULL")
        .bind(&token_hash)
        .bind(&bot_id)
        .execute(&s.db)
        .await?;

    s.hub.disconnect_user(&bot_id).await;
    s.music_bridge.disconnect(&bot_id).await;
    Ok(Json(json!({ "id": bot_id, "token": raw_token })))
}

pub async fn delete_bot(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(bot_id): Path<String>,
) -> ApiResult<Json<Value>> {
    ensure_human_caller(&s, &me).await?;
    let owner: Option<(Option<String>,)> =
        sqlx::query_as("SELECT bot_owner_id FROM users WHERE id = ? AND is_bot = 1")
            .bind(&bot_id)
            .fetch_optional(&s.db)
            .await?;
    let (owner_id,) = owner.ok_or(ApiError::NotFound)?;
    if owner_id.as_deref() != Some(me.as_str()) {
        return Err(ApiError::Forbidden("you do not own this bot"));
    }

    let _guard = s.hub_guard.write().await;
    let guilds: Vec<(String,)> =
        sqlx::query_as("SELECT guild_id FROM guild_members WHERE user_id = ?")
            .bind(&bot_id)
            .fetch_all(&s.db)
            .await?;

    // Retain a tombstone so message history and other author references stay valid.
    let mut tx = s.db.begin().await?;
    sqlx::query(
        "UPDATE users SET username = ?, bot_token_hash = NULL, bot_owner_id = NULL,
        avatar_updated_at = NULL, banner_updated_at = NULL, bio = '', status_text = ''
        WHERE id = ? AND is_bot = 1",
    )
    .bind(format!("deleted_bot_{}", new_id()))
    .bind(&bot_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM guild_music_links WHERE bot_id = ?")
        .bind(&bot_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM guild_members WHERE user_id = ?")
        .bind(&bot_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM user_identities WHERE user_id = ?")
        .bind(&bot_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    s.hub.disconnect_user(&bot_id).await;
    s.music_bridge.disconnect(&bot_id).await;

    for (gid,) in guilds {
        crate::roles::broadcast_roster_viewers(
            &s,
            &gid,
            Some(&bot_id),
            "guild.member_left",
            &json!({ "guild_id": gid, "user_id": bot_id }),
        )
        .await;
    }

    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct InviteBotBody {
    pub guild_id: String,
}

pub async fn invite_bot_to_guild(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(bot_id): Path<String>,
    Json(b): Json<InviteBotBody>,
) -> ApiResult<Json<Value>> {
    ensure_human_caller(&s, &me).await?;

    let _guard = s.hub_guard.read().await;
    add_to_guild(&s, me, bot_id, b, true).await
}

pub async fn add_to_guild(
    s: &AppState,
    me: String,
    bot_id: String,
    b: InviteBotBody,
    require_bot_owner: bool,
) -> ApiResult<Json<Value>> {
    let bot_row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT username, bot_owner_id FROM users WHERE id = ? AND is_bot = 1 AND bot_token_hash IS NOT NULL",
    )
    .bind(&bot_id)
    .fetch_optional(&s.db)
    .await?;
    let (bot_name, bot_owner_id) = bot_row.ok_or(ApiError::NotFound)?;
    if require_bot_owner && bot_owner_id.as_deref() != Some(me.as_str()) {
        return Err(ApiError::Forbidden(
            "only the bot owner can invite this bot",
        ));
    }

    let guild_id = b.guild_id.trim();
    let g_row: Option<(i64,)> = sqlx::query_as("SELECT is_encrypted FROM guilds WHERE id = ?")
        .bind(guild_id)
        .fetch_optional(&s.db)
        .await?;
    let (is_encrypted,) = g_row.ok_or(ApiError::NotFound)?;
    if is_encrypted != 0 {
        return Err(ApiError::BadRequest(
            "server-side bots are disabled in Post-Quantum E2EE servers to preserve zero-knowledge",
        ));
    }

    crate::roles::require_perm(
        s,
        guild_id,
        &me,
        crate::roles::PERM_MANAGE_SERVER,
        "missing Manage Server permission to add a bot",
    )
    .await?;

    // Check ban list & guild member cap.
    let banned: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM guild_bans WHERE guild_id = ? AND user_id = ?")
            .bind(guild_id)
            .bind(&bot_id)
            .fetch_optional(&s.db)
            .await?;
    if banned.is_some() {
        return Err(ApiError::Forbidden("this bot is banned from the server"));
    }

    let inserted = crate::api::add_guild_member(s, guild_id, &bot_id).await?;
    if inserted {
        crate::roles::log_audit(s, guild_id, &me, "bot.added", Some(&bot_id), &bot_name).await;
        crate::roles::broadcast_roster_viewers(
            s,
            guild_id,
            Some(&bot_id),
            "guild.member_joined",
            &json!({ "guild_id": guild_id, "user_id": bot_id, "username": bot_name, "is_bot": true }),
        )
        .await;
    }

    Ok(Json(json!({
        "guild_id": guild_id,
        "bot_id": bot_id,
        "username": bot_name,
        "added": inserted,
    })))
}
