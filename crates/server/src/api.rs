use std::time::Duration;

use axum::{
    Json,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::HeaderMap,
    response::Response,
};
use livekit_api::access_token::{AccessToken, VideoGrants};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::{
        AuthSession, AuthUser, ClientIp, create_session, hash_password, issue_token_with_session,
        verify_password,
    },
    error::{ApiError, ApiResult},
    new_id, now,
};

// ---------- auth ----------

#[derive(Deserialize)]
pub struct Credentials {
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

fn valid_username(u: &str) -> bool {
    (2..=32).contains(&u.len())
        && u.chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.' || c == '-')
}

pub async fn register(
    State(s): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(c): Json<Credentials>,
) -> ApiResult<Json<Value>> {
    s.auth_limiter.check(&ip)?;
    let inst = crate::governance::load_instance_settings(&s).await?;
    if inst.registration_mode == "closed" {
        return Err(ApiError::Forbidden(
            "new registrations are currently closed by the administrator",
        ));
    }
    if !valid_username(&c.username) {
        return Err(ApiError::BadRequest(
            "username must be 2-32 chars: letters, digits, _ . -",
        ));
    }
    if c.password.len() < 8 || c.password.len() > 128 {
        return Err(ApiError::BadRequest("password must be 8-128 characters"));
    }
    let id = new_id();
    let hash = hash_password(c.password).await?;
    let res = sqlx::query(
        "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&c.username)
    .bind(&hash)
    .bind(now())
    .execute(&s.db)
    .await;
    match res {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict("username already taken"));
        }
        Err(e) => return Err(e.into()),
    }
    crate::governance::on_user_registered(&s, &id, &c.username).await;
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let sid = create_session(&s.db, &id, ua).await?;
    let token = issue_token_with_session(&s.config.jwt_secret, &id, 0, Some(&sid))?;
    Ok(Json(json!({
        "token": token,
        "user": {
            "id": id,
            "username": c.username,
            "status_text": null,
            "avatar_updated_at": null,
            "presence_status": "online",
            "bio": null,
            "banner_updated_at": null,
        }
    })))
}

#[derive(sqlx::FromRow)]
struct LoginRow {
    session_version: i64,
    id: String,
    username: String,
    password_hash: String,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    presence_status: String,
    bio: Option<String>,
    banner_updated_at: Option<i64>,
}

pub async fn login(
    State(s): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(c): Json<Credentials>,
) -> ApiResult<Json<Value>> {
    s.auth_limiter.check(&ip)?;
    if c.password.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    let row: Option<LoginRow> = sqlx::query_as(
        "SELECT id, username, session_version, password_hash, status_text, avatar_updated_at, presence_status, bio, banner_updated_at
         FROM users WHERE username = ?",
    )
    .bind(&c.username)
    .fetch_optional(&s.db)
    .await?;
    let r = row.ok_or(ApiError::Unauthorized)?;
    if !verify_password(c.password, r.password_hash).await {
        return Err(ApiError::Unauthorized);
    }
    crate::user_totp::verify_for_user(
        &s,
        &r.id,
        c.totp_code.as_deref(),
        c.recovery_code.as_deref(),
    )
    .await?;
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let sid = create_session(&s.db, &r.id, ua).await?;
    let token =
        issue_token_with_session(&s.config.jwt_secret, &r.id, r.session_version, Some(&sid))?;
    Ok(Json(json!({
        "token": token,
        "user": {
            "id": r.id,
            "username": r.username,
            "status_text": r.status_text,
            "avatar_updated_at": r.avatar_updated_at,
            "presence_status": r.presence_status,
            "bio": r.bio,
            "banner_updated_at": r.banner_updated_at,
        }
    })))
}

#[derive(sqlx::FromRow)]
struct MeRow {
    username: String,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    presence_status: String,
    bio: Option<String>,
    banner_updated_at: Option<i64>,
}

/// Roll the session forward so an active client never has to log in again.
pub async fn refresh(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    let r: MeRow = sqlx::query_as(
        "SELECT username, status_text, avatar_updated_at, presence_status, bio, banner_updated_at FROM users WHERE id = ?",
    )
    .bind(&me)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    // Preserve the authenticated generation even if a reset races this request.
    let raw = headers["authorization"]
        .to_str()
        .map_err(|_| ApiError::Unauthorized)?;
    let jwt = raw
        .split_whitespace()
        .nth(1)
        .ok_or(ApiError::Unauthorized)?;
    let (_, version, existing_sid) =
        crate::auth::verify_token(&s.config.jwt_secret, jwt).ok_or(ApiError::Unauthorized)?;
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let sid = match existing_sid {
        Some(sid) => {
            sqlx::query("UPDATE user_sessions SET last_seen_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
                .bind(now())
                .bind(&sid)
                .bind(&me)
                .execute(&s.db)
                .await?;
            sid
        }
        None => create_session(&s.db, &me, ua).await?,
    };
    let token = issue_token_with_session(&s.config.jwt_secret, &me, version, Some(&sid))?;
    Ok(Json(json!({
        "token": token,
        "user": {
            "id": me,
            "username": r.username,
            "status_text": r.status_text,
            "avatar_updated_at": r.avatar_updated_at,
            "presence_status": r.presence_status,
            "bio": r.bio,
            "banner_updated_at": r.banner_updated_at,
        }
    })))
}

/// Revokes the caller's current session (or bumps `session_version` for legacy tokens without `sid`)
/// and terminates any active WebSocket bound to the revoked session.
pub async fn logout(State(s): State<AppState>, auth: AuthSession) -> ApiResult<Json<Value>> {
    let ts = now();
    if let Some(sid) = auth.session_id {
        sqlx::query("UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
            .bind(ts)
            .bind(&sid)
            .bind(&auth.user_id)
            .execute(&s.db)
            .await?;
        let _ = s.hub.close_session(&auth.user_id, &sid).await;
    } else {
        // Legacy JWT without a session ID: invalidate via session_version bump.
        sqlx::query("UPDATE users SET session_version = session_version + 1 WHERE id = ?")
            .bind(&auth.user_id)
            .execute(&s.db)
            .await?;
        sqlx::query(
            "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(ts)
        .bind(&auth.user_id)
        .execute(&s.db)
        .await?;
        let _ = s.hub.close_user(&auth.user_id).await;
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: String,
    user_agent: Option<String>,
    created_at: i64,
    last_seen_at: i64,
}

pub async fn list_sessions(State(s): State<AppState>, auth: AuthSession) -> ApiResult<Json<Value>> {
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT id, user_agent, created_at, last_seen_at
         FROM user_sessions
         WHERE user_id = ? AND revoked_at IS NULL
         ORDER BY last_seen_at DESC",
    )
    .bind(&auth.user_id)
    .fetch_all(&s.db)
    .await?;
    let current = auth.session_id.as_deref();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "user_agent": r.user_agent,
                "created_at": r.created_at,
                "last_seen_at": r.last_seen_at,
                "is_current": current == Some(r.id.as_str()),
            })
        })
        .collect();
    Ok(Json(json!(list)))
}

pub async fn revoke_session(
    State(s): State<AppState>,
    auth: AuthSession,
    Path(sid): Path<String>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query(
        "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(&sid)
    .bind(&auth.user_id)
    .execute(&s.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    let _ = s.hub.close_session(&auth.user_id, &sid).await;
    Ok(Json(json!({ "ok": true, "revoked_id": sid })))
}

pub async fn me(State(s): State<AppState>, AuthUser(me): AuthUser) -> ApiResult<Json<Value>> {
    let r: MeRow = sqlx::query_as(
        "SELECT username, status_text, avatar_updated_at, presence_status, bio, banner_updated_at FROM users WHERE id = ?",
    )
    .bind(&me)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    Ok(Json(json!({
        "id": me,
        "username": r.username,
        "status_text": r.status_text,
        "avatar_updated_at": r.avatar_updated_at,
        "presence_status": r.presence_status,
        "bio": r.bio,
        "banner_updated_at": r.banner_updated_at,
    })))
}

type ExportUserRow = (String, Option<String>, Option<String>, String, i64);
type ExportSessionRow = (String, Option<String>, i64, i64, Option<i64>);

/// A07: Exports the authenticated user's own account data (strictly scoped to `me`, never includes password hashes).
pub async fn export_my_data(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Value>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    let user_row: Option<ExportUserRow> = sqlx::query_as(
        "SELECT username, status_text, bio, presence_status, created_at FROM users WHERE id = ? AND is_bot = 0",
    )
    .bind(&me)
    .fetch_optional(&s.db)
    .await?;
    let (username, status_text, bio, presence_status, created_at) =
        user_row.ok_or(ApiError::Unauthorized)?;

    let sessions: Vec<ExportSessionRow> = sqlx::query_as(
        "SELECT id, user_agent, created_at, last_seen_at, revoked_at FROM user_sessions WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;

    let guilds: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT g.id, g.name, m.role, m.joined_at
         FROM guild_members m JOIN guilds g ON g.id = m.guild_id
         WHERE m.user_id = ? ORDER BY m.joined_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;

    let devices: Vec<(String, String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT id, label, created_at, revoked_at FROM user_devices WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;

    let messages: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT id, channel_id, content, created_at FROM messages WHERE author_id = ? ORDER BY created_at DESC LIMIT 1000",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;

    let dm_messages: Vec<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, sender_id, recipient_id, content, created_at FROM dm_messages WHERE sender_id = ? ORDER BY created_at DESC LIMIT 1000",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;

    Ok(Json(json!({
        "exported_at": now(),
        "user": {
            "id": me,
            "username": username,
            "status_text": status_text,
            "bio": bio,
            "presence_status": presence_status,
            "created_at": created_at,
        },
        "sessions": sessions.into_iter().map(|(id, ua, ca, ls, rev)| json!({
            "id": id, "user_agent": ua, "created_at": ca, "last_seen_at": ls, "revoked_at": rev
        })).collect::<Vec<_>>(),
        "guilds": guilds.into_iter().map(|(id, name, role, joined_at)| json!({
            "id": id, "name": name, "role": role, "joined_at": joined_at
        })).collect::<Vec<_>>(),
        "e2ee_devices": devices.into_iter().map(|(id, label, ca, rev)| json!({
            "id": id, "label": label, "created_at": ca, "revoked_at": rev
        })).collect::<Vec<_>>(),
        "messages": messages.into_iter().map(|(id, cid, content, ca)| json!({
            "id": id, "channel_id": cid, "content": content, "created_at": ca
        })).collect::<Vec<_>>(),
        "dm_messages": dm_messages.into_iter().map(|(id, sid, rid, content, ca)| json!({
            "id": id, "sender_id": sid, "recipient_id": rid, "content": content, "created_at": ca
        })).collect::<Vec<_>>(),
        "retention_notes": [
            "Audit log entries referencing deleted actor IDs may be retained for guild moderation integrity.",
            "Encrypted E2EE ciphertext previously delivered to other devices remains unreadable without epoch keys."
        ]
    })))
}

#[derive(Deserialize)]
pub struct DeleteAccountIn {
    pub confirm_username: String,
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
}

/// A07: Permanently deletes the authenticated account after explicit re-confirmation,
/// revoking all active sessions and closing active WebSockets immediately.
pub async fn delete_my_account(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(body): Json<DeleteAccountIn>,
) -> ApiResult<Json<Value>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    s.auth_limiter.check(&format!("del:{me}"))?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT username, password_hash FROM users WHERE id = ? AND is_bot = 0")
            .bind(&me)
            .fetch_optional(&s.db)
            .await?;
    let (username, password_hash) = row.ok_or(ApiError::Unauthorized)?;

    if body.confirm_username.trim() != username {
        return Err(ApiError::BadRequest(
            "confirm_username must match your exact username",
        ));
    }

    // Always require password re-authentication (never allow bare confirm_username alone).
    let pw = body
        .current_password
        .as_deref()
        .filter(|p| p.len() <= 128)
        .ok_or(ApiError::Unauthorized)?;
    if !verify_password(pw.to_string(), password_hash).await {
        return Err(ApiError::Unauthorized);
    }

    // Enforce active 2FA before permanent account deletion.
    crate::user_totp::verify_for_user(
        &s,
        &me,
        body.totp_code.as_deref(),
        body.recovery_code.as_deref(),
    )
    .await?;

    // Guilds have a strict non-cascading owner_id FK; require explicit transfer or deletion first.
    let owned_guilds: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM guilds WHERE owner_id = ?")
        .bind(&me)
        .fetch_one(&s.db)
        .await?;
    if owned_guilds > 0 {
        return Err(ApiError::Conflict(
            "transfer or delete owned servers before deleting your account",
        ));
    }

    let ts = now();
    let mut tx = s.db.begin().await?;
    sqlx::query("UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(ts)
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE users SET session_version = session_version + 1 WHERE id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    let _ = sqlx::query("DELETE FROM admin_codes WHERE owner_id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await;
    sqlx::query("DELETE FROM push_subscriptions WHERE user_id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM user_devices WHERE user_id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM friendships WHERE owner_id = ? OR friend_id = ?")
        .bind(&me)
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM blocks WHERE blocker_id = ? OR blocked_id = ?")
        .bind(&me)
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM guild_members WHERE user_id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    // Clean non-cascading FKs from 0001_init.sql before deleting the user row.
    sqlx::query("DELETE FROM remote_sessions WHERE controller_id = ? OR host_id = ?")
        .bind(&me)
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    let _ = sqlx::query("UPDATE messages SET pinned_by = NULL WHERE pinned_by = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await;
    sqlx::query("DELETE FROM messages WHERE author_id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let _ = s.hub.close_user(&me).await;
    s.admin_sessions.revoke_user(&me);

    Ok(Json(json!({
        "deleted": true,
        "retained_notes": [
            "Guild audit logs referencing the deleted account ID may be retained for server moderation history.",
            "Any locally cached E2EE messages on other participants' devices are outside server control."
        ]
    })))
}

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    current_password: String,
    new_password: String,
}

pub async fn change_password(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
    Json(b): Json<ChangePasswordBody>,
) -> ApiResult<Json<Value>> {
    s.auth_limiter.check(&format!("pw:{me}"))?;
    if b.new_password.len() < 8 || b.new_password.len() > 128 || b.current_password.len() > 128 {
        return Err(ApiError::BadRequest("password must be 8-128 characters"));
    }
    let (hash,): (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE id = ?")
        .bind(&me)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if !verify_password(b.current_password, hash.clone()).await {
        return Err(ApiError::Forbidden("current password is incorrect"));
    }
    let new_hash = hash_password(b.new_password).await?;
    let next_version: Option<i64> = sqlx::query_scalar(
        "UPDATE users SET password_hash = ?, session_version = session_version + 1
         WHERE id = ? AND password_hash = ? RETURNING session_version",
    )
    .bind(&new_hash)
    .bind(&me)
    .bind(hash)
    .fetch_optional(&s.db)
    .await?;
    let Some(version) = next_version else {
        return Err(ApiError::Unauthorized);
    };
    let ts = now();
    let _ = sqlx::query(
        "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(ts)
    .bind(&me)
    .execute(&s.db)
    .await;
    let _ = sqlx::query("DELETE FROM admin_codes WHERE owner_id = ?")
        .bind(&me)
        .execute(&s.db)
        .await;
    s.hub.disconnect_user(&me).await;
    s.admin_sessions.revoke_user(&me);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let sid = create_session(&s.db, &me, ua).await?;
    let token = issue_token_with_session(&s.config.jwt_secret, &me, version, Some(&sid))?;
    Ok(Json(json!({ "ok": true, "token": token })))
}

// ---------- guilds & channels ----------

#[derive(Serialize, Clone)]
pub struct Guild {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub invite_code: String,
    pub description: String,
    pub icon_updated_at: Option<i64>,
    pub banner_updated_at: Option<i64>,
    pub afk_channel_id: Option<String>,
    pub afk_timeout_secs: i64,
    pub verification_level: i64,
    pub invites_paused: bool,
    pub hide_members: bool,
    pub is_primary: bool,
    pub is_encrypted: bool,
    pub e2ee_suite: Option<String>,
    pub e2ee_admission_mode: String,
}

impl Guild {
    pub fn for_chat(mut self) -> Self {
        if self.is_primary {
            self.invite_code.clear();
        }
        self
    }

    pub fn for_broadcast(mut self) -> Self {
        self.invite_code.clear();
        self
    }
}

#[derive(sqlx::FromRow)]
struct GuildRow {
    id: String,
    name: String,
    owner_id: String,
    invite_code: String,
    description: String,
    icon_updated_at: Option<i64>,
    banner_updated_at: Option<i64>,
    afk_channel_id: Option<String>,
    afk_timeout_secs: i64,
    verification_level: i64,
    invites_paused: i64,
    hide_members: i64,
    is_primary: i64,
    is_encrypted: i64,
    e2ee_suite: Option<String>,
    e2ee_admission_mode: String,
}

impl From<GuildRow> for Guild {
    fn from(r: GuildRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            owner_id: r.owner_id,
            invite_code: r.invite_code,
            description: r.description,
            icon_updated_at: r.icon_updated_at,
            banner_updated_at: r.banner_updated_at,
            afk_channel_id: r.afk_channel_id,
            afk_timeout_secs: r.afk_timeout_secs,
            verification_level: r.verification_level,
            invites_paused: r.invites_paused != 0,
            hide_members: r.hide_members != 0,
            is_primary: r.is_primary != 0,
            is_encrypted: r.is_encrypted != 0,
            e2ee_suite: r.e2ee_suite,
            e2ee_admission_mode: r.e2ee_admission_mode,
        }
    }
}

pub(crate) async fn fetch_guild(s: &AppState, guild_id: &str) -> ApiResult<Guild> {
    let row: GuildRow = sqlx::query_as(
        "SELECT g.id, g.name, g.owner_id, g.invite_code, g.description, g.icon_updated_at, g.banner_updated_at,
                g.afk_channel_id, g.afk_timeout_secs, g.verification_level, g.invites_paused, g.hide_members,
                CASE WHEN g.id = (SELECT primary_guild_id FROM app_settings WHERE id = 1) THEN 1 ELSE 0 END AS is_primary,
                g.is_encrypted, g.e2ee_suite, g.e2ee_admission_mode
         FROM guilds g WHERE g.id = ?",
    )
    .bind(guild_id)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(Guild::from(row))
}

#[derive(Serialize, Clone)]
pub struct Channel {
    pub(crate) id: String,
    pub(crate) guild_id: String,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) category_id: Option<String>,
    pub(crate) position: i64,
    pub(crate) user_limit: i64,
    pub(crate) bitrate: i64,
    pub(crate) slowmode_secs: i64,
    pub(crate) has_password: bool,
    pub(crate) is_private: bool,
}

#[derive(sqlx::FromRow)]
struct ChannelRow {
    id: String,
    guild_id: String,
    name: String,
    kind: String,
    category_id: Option<String>,
    position: i64,
    user_limit: i64,
    bitrate: i64,
    slowmode_secs: i64,
    password_hash: Option<String>,
    everyone_deny: i64,
}

impl ChannelRow {
    fn into_out(self) -> Channel {
        Channel {
            id: self.id,
            guild_id: self.guild_id,
            name: self.name,
            kind: self.kind,
            category_id: self.category_id,
            position: self.position,
            user_limit: self.user_limit,
            bitrate: self.bitrate,
            slowmode_secs: self.slowmode_secs,
            has_password: self.password_hash.is_some(),
            is_private: self.everyone_deny & crate::roles::PERM_VIEW_CHANNEL != 0,
        }
    }
}

#[derive(Deserialize)]
pub struct NameBody {
    name: String,
    #[serde(default)]
    e2ee_admission_mode: Option<String>,
}

#[derive(Deserialize)]
pub struct GuildUpdateBody {
    name: Option<String>,
    description: Option<String>,
    /// Empty string clears AFK channel; Some(id) sets it.
    afk_channel_id: Option<String>,
    afk_timeout_secs: Option<i64>,
    verification_level: Option<i64>,
    invites_paused: Option<bool>,
    hide_members: Option<bool>,
    e2ee_admission_mode: Option<String>,
}

async fn member_role(s: &AppState, guild: &str, user: &str) -> ApiResult<Option<String>> {
    let r: Option<(String,)> =
        sqlx::query_as("SELECT role FROM guild_members WHERE guild_id = ? AND user_id = ?")
            .bind(guild)
            .bind(user)
            .fetch_optional(&s.db)
            .await?;
    Ok(r.map(|(role,)| role))
}

pub(crate) async fn is_member(s: &AppState, guild: &str, user: &str) -> ApiResult<bool> {
    Ok(member_role(s, guild, user).await?.is_some())
}

async fn broadcast_guild<T: Serialize>(s: &AppState, guild_id: &str, kind: &str, data: &T) {
    let members: Vec<(String,)> =
        sqlx::query_as("SELECT user_id FROM guild_members WHERE guild_id = ?")
            .bind(guild_id)
            .fetch_all(&s.db)
            .await
            .unwrap_or_default();
    for (uid,) in members {
        s.hub.send(&uid, kind, data).await;
    }
}

pub async fn create_guild(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<NameBody>,
) -> ApiResult<Json<Guild>> {
    s.action_limiter.check_create(&me)?;
    crate::governance::require_can_create_server(&s, &me).await?;
    let name = b.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::BadRequest("name must be 1-64 characters"));
    }
    let id = new_id();
    let invite: String = new_id().chars().filter(|c| *c != '-').take(8).collect();
    let e2ee_suite = tiscord_crypto::CIPHERSUITE_ID;
    let e2ee_admission_mode = match b.e2ee_admission_mode.as_deref() {
        Some("admin_approve") => "admin_approve",
        Some("signed_ticket") => "signed_ticket",
        Some("auto") | None => "auto",
        _ => return Err(ApiError::BadRequest("invalid e2ee_admission_mode")),
    };
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    crate::governance::require_can_create_server_conn(&mut tx, &me).await?;
    sqlx::query(
        "INSERT INTO guilds (id, name, owner_id, invite_code, created_at, is_encrypted, e2ee_suite, e2ee_admission_mode)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(&me)
    .bind(&invite)
    .bind(now())
    .bind(1_i64)
    .bind(e2ee_suite)
    .bind(e2ee_admission_mode)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO guild_members (guild_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)",
    )
    .bind(&id)
    .bind(&me)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    // Auto-admit all active devices belonging to the server creator into the encrypted guild.
    {
        let ts = now();
        sqlx::query(
            "INSERT OR IGNORE INTO e2ee_admission_requests
             (guild_id, user_id, device_id, status, decided_by, created_at, updated_at)
             SELECT ?, ?, id, 'admitted', ?, ?, ?
             FROM user_devices WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(&id)
        .bind(&me)
        .bind(&me)
        .bind(ts)
        .bind(ts)
        .bind(&me)
        .execute(&mut *tx)
        .await?;
    }
    for (n, k) in [("general", "text"), ("Lobby", "voice")] {
        sqlx::query(
            "INSERT INTO channels (id, guild_id, name, kind, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(new_id())
        .bind(&id)
        .bind(n)
        .bind(k)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    crate::roles::seed_guild_roles_conn(&mut *tx, &id).await?;
    tx.commit().await?;
    crate::governance::maybe_claim_primary_guild(&s, &id, &me).await;
    Ok(Json(fetch_guild(&s, &id).await?))
}

pub async fn update_guild(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<GuildUpdateBody>,
) -> ApiResult<Json<Guild>> {
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        crate::roles::PERM_MANAGE_SERVER,
        "only owners and managers can edit the server",
    )
    .await?;
    let existing = fetch_guild(&s, &guild).await?;

    let name = match b.name {
        Some(ref n) => {
            let t = n.trim();
            if t.is_empty() || t.len() > 64 {
                return Err(ApiError::BadRequest("name must be 1-64 characters"));
            }
            t.to_string()
        }
        None => existing.name,
    };

    let description = match b.description {
        Some(ref d) => {
            let t = d.trim();
            if t.chars().count() > 300 {
                return Err(ApiError::BadRequest(
                    "description must be at most 300 characters",
                ));
            }
            t.to_string()
        }
        None => existing.description,
    };

    let afk_channel_id = match b.afk_channel_id {
        Some(ref cid) if cid.trim().is_empty() => None,
        Some(ref cid) => {
            let valid: Option<(String,)> =
                sqlx::query_as("SELECT kind FROM channels WHERE id = ? AND guild_id = ?")
                    .bind(cid)
                    .bind(&guild)
                    .fetch_optional(&s.db)
                    .await?;
            match valid {
                Some((k,)) if k == "voice" => Some(cid.clone()),
                _ => {
                    return Err(ApiError::BadRequest(
                        "AFK channel must be a voice channel in this server",
                    ));
                }
            }
        }
        None => existing.afk_channel_id,
    };
    let afk_timeout_secs = b
        .afk_timeout_secs
        .unwrap_or(existing.afk_timeout_secs)
        .clamp(0, 3600);
    let verification_level = b
        .verification_level
        .unwrap_or(existing.verification_level)
        .clamp(0, 2);
    let invites_paused = b.invites_paused.unwrap_or(existing.invites_paused);
    let e2ee_admission_mode = match b.e2ee_admission_mode.as_deref() {
        Some(mode) => {
            if me != existing.owner_id {
                return Err(ApiError::Forbidden(
                    "only the server owner can change E2EE device admission mode",
                ));
            }
            match mode {
                "auto" | "admin_approve" | "signed_ticket" => mode.to_string(),
                _ => return Err(ApiError::BadRequest("invalid e2ee_admission_mode")),
            }
        }
        None => existing.e2ee_admission_mode.clone(),
    };

    sqlx::query(
        "UPDATE guilds SET name = ?, description = ?, afk_channel_id = ?, afk_timeout_secs = ?, verification_level = ?, invites_paused = ?, hide_members = COALESCE(?, hide_members), e2ee_admission_mode = ? WHERE id = ?",
    )
    .bind(&name)
    .bind(&description)
    .bind(&afk_channel_id)
    .bind(afk_timeout_secs)
    .bind(verification_level)
    .bind(invites_paused as i64)
    .bind(b.hide_members)
    .bind(&e2ee_admission_mode)
    .bind(&guild)
    .execute(&s.db)
    .await?;
    if e2ee_admission_mode == "auto" && existing.e2ee_admission_mode != "auto" {
        let pending: Vec<(String, String)> = sqlx::query_as(
            "SELECT device_id, user_id FROM e2ee_admission_requests WHERE guild_id = ? AND status = 'pending'",
        )
        .bind(&guild)
        .fetch_all(&s.db)
        .await?;
        if !pending.is_empty() {
            sqlx::query(
                "UPDATE e2ee_admission_requests SET status = 'admitted', decided_by = ?, updated_at = ? WHERE guild_id = ? AND status = 'pending'",
            )
            .bind(&existing.owner_id)
            .bind(now())
            .bind(&guild)
            .execute(&s.db)
            .await?;
            for (device_id, user_id) in pending {
                crate::roles::broadcast_roster_viewers(
                    &s,
                    &guild,
                    Some(&user_id),
                    "e2ee.admission_updated",
                    &json!({
                        "guild_id": guild,
                        "device_id": device_id,
                        "status": "admitted",
                    }),
                )
                .await;
            }
        }
    }
    let g = fetch_guild(&s, &guild).await?;
    crate::roles::log_audit(&s, &guild, &me, "guild.updated", Some(&guild), &g.name).await;
    broadcast_guild(&s, &guild, "guild.updated", &g.clone().for_broadcast()).await;
    Ok(Json(g))
}

pub async fn delete_guild(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Value>> {
    let owner: Option<(String,)> = sqlx::query_as("SELECT owner_id FROM guilds WHERE id = ?")
        .bind(&guild)
        .fetch_optional(&s.db)
        .await?;
    match owner {
        None => return Err(ApiError::NotFound),
        Some((o,)) if o != me => {
            return Err(ApiError::Forbidden("only the owner can delete the server"));
        }
        _ => {}
    }
    let members: Vec<(String,)> =
        sqlx::query_as("SELECT user_id FROM guild_members WHERE guild_id = ?")
            .bind(&guild)
            .fetch_all(&s.db)
            .await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    if sqlx::query("SELECT id FROM app_settings WHERE primary_guild_id=?")
        .bind(&guild)
        .fetch_optional(&mut *tx)
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "select a different primary hub before deletion",
        ));
    }
    let rooms = crate::media::rooms_for_deletion(&mut tx, &guild, None).await?;
    sqlx::query("DELETE FROM guilds WHERE id = ?")
        .bind(&guild)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    crate::media::close_rooms(&s, rooms).await;
    let payload = json!({ "id": guild });
    for (uid,) in members {
        s.hub.send(&uid, "guild.deleted", &payload).await;
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn leave_guild(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Value>> {
    let role = member_role(&s, &guild, &me)
        .await?
        .ok_or(ApiError::NotFound)?;
    if role == "owner" {
        return Err(ApiError::BadRequest(
            "server owner cannot leave; delete the server instead",
        ));
    }
    sqlx::query("DELETE FROM guild_members WHERE guild_id = ? AND user_id = ?")
        .bind(&guild)
        .bind(&me)
        .execute(&s.db)
        .await?;
    if let Some(old) = s.hub.voice_leave(&me, None).await {
        if old.guild_id == guild {
            crate::media::evict(&s, &old.channel_id, &old.user_id).await;
            broadcast_voice(&s, &guild, &old, false).await;
        } else {
            s.hub.voice_join(old).await;
        }
    }
    let payload = json!({ "guild_id": guild, "user_id": me });
    crate::roles::broadcast_roster_viewers(&s, &guild, Some(&me), "guild.member_left", &payload)
        .await;
    s.hub.send(&me, "guild.member_left", &payload).await;
    Ok(Json(json!({ "left": true })))
}

pub async fn regenerate_invite(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Guild>> {
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        crate::roles::PERM_MANAGE_SERVER,
        "missing Manage Server permission",
    )
    .await?;
    let invite: String = new_id().chars().filter(|c| *c != '-').take(8).collect();
    sqlx::query("UPDATE guilds SET invite_code = ? WHERE id = ?")
        .bind(&invite)
        .bind(&guild)
        .execute(&s.db)
        .await?;
    let g = fetch_guild(&s, &guild).await?;
    broadcast_guild(&s, &guild, "guild.updated", &g.clone().for_broadcast()).await;
    Ok(Json(g))
}

pub(crate) async fn load_user_guilds(s: &AppState, user_id: &str) -> ApiResult<Vec<Guild>> {
    let rows: Vec<GuildRow> = sqlx::query_as(
        "SELECT g.id, g.name, g.owner_id, g.invite_code, g.description, g.icon_updated_at, g.banner_updated_at,
                g.afk_channel_id, g.afk_timeout_secs, g.verification_level, g.invites_paused, g.hide_members,
                CASE WHEN g.id = (SELECT primary_guild_id FROM app_settings WHERE id = 1) THEN 1 ELSE 0 END AS is_primary,
                g.is_encrypted, g.e2ee_suite, g.e2ee_admission_mode
         FROM guilds g
         JOIN guild_members m ON m.guild_id = g.id WHERE m.user_id = ? ORDER BY g.created_at",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut g = Guild::from(row);
        // Hide permanent invite code from members who lack Create Invites / Manage Server permission.
        let perms = crate::roles::effective_permissions(s, &g.id, user_id)
            .await?
            .unwrap_or(0);
        if !crate::roles::has_perm(perms, crate::roles::PERM_CREATE_INVITES)
            && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_SERVER)
        {
            g.invite_code.clear();
        }
        out.push(g.for_chat());
    }
    Ok(out)
}

pub async fn list_guilds(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Vec<Guild>>> {
    Ok(Json(load_user_guilds(&s, &me).await?))
}

#[derive(Deserialize)]
pub struct JoinBody {
    code: String,
}

#[derive(sqlx::FromRow)]
struct ManagedInviteRow {
    code: String,
    guild_id: String,
    max_uses: i64,
    uses: i64,
    expires_at: Option<i64>,
}

pub(crate) async fn add_guild_member(s: &AppState, guild: &str, user: &str) -> ApiResult<bool> {
    let cap = crate::governance::load_instance_settings(s)
        .await?
        .max_members_per_guild;
    let inserted = sqlx::query("INSERT OR IGNORE INTO guild_members (guild_id, user_id, role, joined_at)
        SELECT ?1, ?2, 'member', ?3 WHERE (SELECT COUNT(*) FROM guild_members WHERE guild_id = ?1) < ?4
        AND EXISTS (SELECT 1 FROM users WHERE id = ?2 AND (is_bot = 0 OR bot_token_hash IS NOT NULL))")
        .bind(guild).bind(user).bind(now()).bind(cap).execute(&s.db).await?.rows_affected() > 0;
    if !inserted && !is_member(s, guild, user).await? {
        return Err(ApiError::Forbidden(
            "server member limit reached or account unavailable",
        ));
    }
    Ok(inserted)
}

async fn resolve_invite(s: &AppState, me: &str, code: &str) -> ApiResult<(Guild, Option<String>)> {
    let mut managed_code: Option<String> = None;

    let g: Guild = if let Some(inv) = sqlx::query_as::<_, ManagedInviteRow>(
        "SELECT code, guild_id, max_uses, uses, expires_at FROM guild_invites WHERE code = ?",
    )
    .bind(code)
    .fetch_optional(&s.db)
    .await?
    {
        if inv.expires_at.is_some_and(|exp| exp <= now()) {
            return Err(ApiError::BadRequest("this invite link has expired"));
        }
        if inv.max_uses > 0 && inv.uses >= inv.max_uses {
            return Err(ApiError::BadRequest(
                "this invite link has reached its maximum uses",
            ));
        }
        managed_code = Some(inv.code);
        fetch_guild(s, &inv.guild_id).await?
    } else {
        let row: GuildRow = sqlx::query_as(
            "SELECT g.id, g.name, g.owner_id, g.invite_code, g.description, g.icon_updated_at, g.banner_updated_at,
                    g.afk_channel_id, g.afk_timeout_secs, g.verification_level, g.invites_paused, g.hide_members,
                    CASE WHEN g.id = (SELECT primary_guild_id FROM app_settings WHERE id = 1) THEN 1 ELSE 0 END AS is_primary,
                    g.is_encrypted, g.e2ee_suite, g.e2ee_admission_mode
             FROM guilds g WHERE g.invite_code = ?",
        )
        .bind(code)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::NotFound)?;
        Guild::from(row)
    };

    if g.invites_paused {
        return Err(ApiError::Forbidden(
            "invites are currently paused for this server",
        ));
    }

    let banned: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM guild_bans WHERE guild_id = ? AND user_id = ?")
            .bind(&g.id)
            .bind(me)
            .fetch_optional(&s.db)
            .await?;
    if banned.is_some() {
        return Err(ApiError::Forbidden("you are banned from this server"));
    }

    Ok((g, managed_code))
}

pub async fn preview_invite(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Query(b): Query<JoinBody>,
) -> ApiResult<Json<Value>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    let (g, _) = resolve_invite(&s, &me, b.code.trim()).await?;
    let (members,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM guild_members WHERE guild_id = ?")
            .bind(&g.id)
            .fetch_one(&s.db)
            .await?;
    Ok(Json(json!({"name": g.name, "members": members})))
}

pub async fn join_guild(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<JoinBody>,
) -> ApiResult<Json<Guild>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    let (mut g, managed_code) = resolve_invite(&s, &me, b.code.trim()).await?;
    let cap = crate::governance::load_instance_settings(&s)
        .await?
        .max_members_per_guild;
    let ts = now();
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let already: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM guild_members WHERE guild_id = ? AND user_id = ?)",
    )
    .bind(&g.id)
    .bind(&me)
    .fetch_one(&mut *tx)
    .await?;
    let inserted = if already {
        false
    } else {
        if let Some(ref mc) = managed_code {
            let consumed = sqlx::query(
                "UPDATE guild_invites SET uses = uses + 1
                 WHERE code = ? AND (max_uses = 0 OR uses < max_uses)
                   AND (expires_at IS NULL OR expires_at > ?)",
            )
            .bind(mc)
            .bind(ts)
            .execute(&mut *tx)
            .await?;
            if consumed.rows_affected() != 1 {
                return Err(ApiError::BadRequest(
                    "this invite link has expired or reached its maximum uses",
                ));
            }
        }
        let res = sqlx::query(
            "INSERT OR IGNORE INTO guild_members (guild_id, user_id, role, joined_at)
             SELECT ?1, ?2, 'member', ?3 WHERE (SELECT COUNT(*) FROM guild_members WHERE guild_id = ?1) < ?4
             AND EXISTS (SELECT 1 FROM users WHERE id = ?2 AND (is_bot = 0 OR bot_token_hash IS NOT NULL))",
        )
        .bind(&g.id)
        .bind(&me)
        .bind(ts)
        .bind(cap)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::Forbidden(
                "server member limit reached or account unavailable",
            ));
        }
        true
    };
    tx.commit().await?;
    if inserted {
        let (username,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
            .bind(&me)
            .fetch_one(&s.db)
            .await?;
        crate::roles::broadcast_roster_viewers(
            &s,
            &g.id,
            Some(&me),
            "guild.member_joined",
            &json!({ "guild_id": g.id, "user_id": me, "username": username }),
        )
        .await;
    }
    let perms = crate::roles::effective_permissions(&s, &g.id, &me)
        .await?
        .unwrap_or(0);
    if !crate::roles::has_perm(perms, crate::roles::PERM_CREATE_INVITES)
        && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_SERVER)
    {
        g.invite_code.clear();
    }
    Ok(Json(g.for_chat()))
}

pub(crate) async fn load_guild_channels(s: &AppState, guild_id: &str) -> ApiResult<Vec<Channel>> {
    let rows: Vec<ChannelRow> = sqlx::query_as(
        "SELECT id, guild_id, name, kind, category_id, position, user_limit, bitrate, slowmode_secs, password_hash,
                COALESCE((SELECT o.deny_perms FROM channel_overrides o JOIN guild_roles r ON r.id = o.role_id
                          WHERE o.channel_id = channels.id AND r.is_default = 1), 0) AS everyone_deny
         FROM channels WHERE guild_id = ? ORDER BY position ASC, created_at ASC",
    )
    .bind(guild_id)
    .fetch_all(&s.db)
    .await?;
    Ok(rows.into_iter().map(ChannelRow::into_out).collect())
}

pub async fn list_channels(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Vec<Channel>>> {
    if !is_member(&s, &guild, &me).await? {
        return Err(ApiError::Forbidden("not a member"));
    }
    let all = load_guild_channels(&s, &guild).await?;
    let mut visible = Vec::with_capacity(all.len());
    for ch in all {
        if let Some(perms) =
            crate::roles::effective_channel_permissions(&s, &guild, &ch.id, &me).await?
            && crate::roles::has_perm(perms, crate::roles::PERM_VIEW_CHANNEL)
        {
            visible.push(ch);
        }
    }
    Ok(Json(visible))
}

#[derive(Deserialize)]
pub struct NewChannel {
    name: String,
    kind: String,
    category_id: Option<String>,
    #[serde(default)]
    user_limit: i64,
    bitrate: Option<i64>,
    #[serde(default)]
    slowmode_secs: i64,
    password: Option<String>,
}

pub async fn create_channel(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<NewChannel>,
) -> ApiResult<Json<Channel>> {
    create_channel_inner(s, me, guild, b, None).await
}

#[derive(Deserialize)]
pub struct PrivateChannel {
    #[serde(flatten)]
    channel: NewChannel,
    #[serde(default)]
    role_ids: Vec<String>,
    #[serde(default)]
    user_ids: Vec<String>,
}

// A separate route prevents older servers from silently creating a public channel.
pub async fn create_private_channel(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<PrivateChannel>,
) -> ApiResult<Json<Channel>> {
    if !b.user_ids.is_empty() && !can_list_members(&s, &guild, &me).await? {
        return Err(ApiError::Forbidden("member list is hidden"));
    }
    create_channel_inner(s, me, guild, b.channel, Some((b.role_ids, b.user_ids))).await
}

async fn create_channel_inner(
    s: AppState,
    me: String,
    guild: String,
    b: NewChannel,
    audience: Option<(Vec<String>, Vec<String>)>,
) -> ApiResult<Json<Channel>> {
    s.action_limiter.check_create(&me)?;
    let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM guilds WHERE id = ?")
        .bind(&guild)
        .fetch_optional(&s.db)
        .await?;
    if exists.is_none() {
        return Err(ApiError::NotFound);
    }
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        crate::roles::PERM_MANAGE_CHANNELS,
        "missing Manage Channels permission",
    )
    .await?;
    let inst = crate::governance::load_instance_settings(&s).await?;
    let (ch_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM channels WHERE guild_id = ?")
        .bind(&guild)
        .fetch_one(&s.db)
        .await?;
    if ch_count >= inst.max_channels_per_guild {
        return Err(ApiError::BadRequest(
            "server has reached the maximum number of channels",
        ));
    }
    if b.kind != "text" && b.kind != "voice" {
        return Err(ApiError::BadRequest("kind must be 'text' or 'voice'"));
    }
    let name = b.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::BadRequest("name must be 1-64 characters"));
    }
    let category_id = match b
        .category_id
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        Some(cid) => {
            let ok: Option<(i64,)> =
                sqlx::query_as("SELECT 1 FROM channel_categories WHERE id = ? AND guild_id = ?")
                    .bind(cid)
                    .bind(&guild)
                    .fetch_optional(&s.db)
                    .await?;
            if ok.is_none() {
                return Err(ApiError::BadRequest("category not found in this server"));
            }
            Some(cid.to_string())
        }
        None => None,
    };
    let user_limit = if b.kind == "voice" {
        b.user_limit.clamp(0, 99)
    } else {
        0
    };
    let bitrate = if b.kind == "voice" {
        b.bitrate.unwrap_or(64_000).clamp(32_000, 384_000)
    } else {
        64_000
    };
    let slowmode_secs = if b.kind == "text" {
        b.slowmode_secs.clamp(0, 21_600)
    } else {
        0
    };
    let password_hash = match b
        .password
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(pw) if b.kind == "voice" => {
            if pw.len() > 64 {
                return Err(ApiError::BadRequest(
                    "channel password must be at most 64 characters",
                ));
            }
            Some(hash_password(pw.to_string()).await?)
        }
        _ => None,
    };

    let next_pos: i64 = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT MAX(position) FROM channels WHERE guild_id = ? AND COALESCE(category_id, '') = COALESCE(?, '')",
    )
    .bind(&guild)
    .bind(&category_id)
    .fetch_one(&s.db)
    .await?
    .map(|p| p + 1)
    .unwrap_or(0);

    let id = new_id();
    let mut tx = s.db.begin().await?;
    sqlx::query(
        "INSERT INTO channels (id, guild_id, name, kind, category_id, position, user_limit, bitrate, slowmode_secs, password_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&guild)
    .bind(name)
    .bind(&b.kind)
    .bind(&category_id)
    .bind(next_pos)
    .bind(user_limit)
    .bind(bitrate)
    .bind(slowmode_secs)
    .bind(&password_hash)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    let is_private = audience.is_some();
    if let Some((mut roles, mut users)) = audience {
        roles.sort_unstable();
        roles.dedup();
        let view = crate::roles::PERM_VIEW_CHANNEL;
        let everyone: String =
            sqlx::query_scalar("SELECT id FROM guild_roles WHERE guild_id = ? AND is_default = 1")
                .bind(&guild)
                .fetch_one(&mut *tx)
                .await?;
        sqlx::query("INSERT INTO channel_overrides (channel_id, role_id, allow_perms, deny_perms) VALUES (?, ?, 0, ?)")
            .bind(&id).bind(everyone).bind(view).execute(&mut *tx).await?;
        for role in roles {
            let result = sqlx::query(
                "INSERT INTO channel_overrides (channel_id, role_id, allow_perms, deny_perms)
                 SELECT ?, id, ?, 0 FROM guild_roles WHERE guild_id = ? AND id = ? AND is_default = 0",
            ).bind(&id).bind(view).bind(&guild).bind(role).execute(&mut *tx).await?;
            if result.rows_affected() != 1 {
                return Err(ApiError::BadRequest("invalid private channel role"));
            }
        }
        users.push(me.clone());
        users.sort_unstable();
        users.dedup();
        for user in users {
            let result = sqlx::query(
                "INSERT INTO channel_member_overrides (channel_id, guild_id, user_id, allow_perms, deny_perms)
                 SELECT ?, guild_id, user_id, ?, 0 FROM guild_members WHERE guild_id = ? AND user_id = ?",
            ).bind(&id).bind(view).bind(&guild).bind(user).execute(&mut *tx).await?;
            if result.rows_affected() != 1 {
                return Err(ApiError::BadRequest("invalid private channel member"));
            }
        }
    }
    tx.commit().await?;
    let ch = Channel {
        id: id.clone(),
        guild_id: guild.clone(),
        name: name.to_string(),
        kind: b.kind,
        category_id,
        position: next_pos,
        user_limit,
        bitrate,
        slowmode_secs,
        has_password: password_hash.is_some(),
        is_private,
    };
    crate::roles::log_audit(&s, &guild, &me, "channel.created", Some(&id), &ch.name).await;
    crate::roles::broadcast_channel_viewers(&s, &guild, &id, "guild.channel_created", &ch).await;
    Ok(Json(ch))
}

#[derive(Deserialize)]
pub struct ChannelUpdateBody {
    voice_backends: Option<Vec<String>>,
    name: Option<String>,
    /// Empty string unsets category; Some(id) sets it.
    category_id: Option<String>,
    position: Option<i64>,
    user_limit: Option<i64>,
    bitrate: Option<i64>,
    slowmode_secs: Option<i64>,
    /// Empty string clears channel password; non-empty sets a new password.
    password: Option<String>,
}

pub async fn update_channel(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, cid)): Path<(String, String)>,
    Json(b): Json<ChannelUpdateBody>,
) -> ApiResult<Json<Channel>> {
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        crate::roles::PERM_MANAGE_CHANNELS,
        "missing Manage Channels permission",
    )
    .await?;
    crate::roles::require_channel_perm(
        &s,
        &guild,
        &cid,
        &me,
        crate::roles::PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;
    let existing: ChannelRow = sqlx::query_as(
        "SELECT id, guild_id, name, kind, category_id, position, user_limit, bitrate, slowmode_secs, password_hash,
                COALESCE((SELECT o.deny_perms FROM channel_overrides o JOIN guild_roles r ON r.id = o.role_id
                          WHERE o.channel_id = channels.id AND r.is_default = 1), 0) AS everyone_deny
         FROM channels WHERE id = ? AND guild_id = ?",
    )
    .bind(&cid)
    .bind(&guild)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    let name = match b.name {
        Some(ref n) => {
            let t = n.trim();
            if t.is_empty() || t.len() > 64 {
                return Err(ApiError::BadRequest("name must be 1-64 characters"));
            }
            t.to_string()
        }
        None => existing.name,
    };
    let category_id = match b.category_id {
        Some(ref c) if c.trim().is_empty() => None,
        Some(ref c) => {
            let ok: Option<(i64,)> =
                sqlx::query_as("SELECT 1 FROM channel_categories WHERE id = ? AND guild_id = ?")
                    .bind(c)
                    .bind(&guild)
                    .fetch_optional(&s.db)
                    .await?;
            if ok.is_none() {
                return Err(ApiError::BadRequest("category not found in this server"));
            }
            Some(c.clone())
        }
        None => existing.category_id,
    };
    let position = b.position.unwrap_or(existing.position).clamp(0, 10_000);
    let user_limit = b.user_limit.unwrap_or(existing.user_limit).clamp(0, 99);
    let bitrate = b.bitrate.unwrap_or(existing.bitrate).clamp(32_000, 384_000);
    let slowmode_secs = if existing.kind == "text" {
        b.slowmode_secs
            .unwrap_or(existing.slowmode_secs)
            .clamp(0, 21_600)
    } else {
        0
    };
    let password_hash = match b.password {
        Some(ref p) if p.trim().is_empty() => None,
        Some(ref p) => {
            if p.len() > 64 {
                return Err(ApiError::BadRequest(
                    "channel password must be at most 64 characters",
                ));
            }
            Some(hash_password(p.trim().to_string()).await?)
        }
        None => existing.password_hash,
    };

    if b.voice_backends.is_some() {
        return Err(ApiError::Forbidden(
            "use the admin panel to configure regions",
        ));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "UPDATE channels SET name = ?, category_id = ?, position = ?, user_limit = ?, bitrate = ?, slowmode_secs = ?, password_hash = ?
         WHERE id = ? AND guild_id = ?",
    )
    .bind(&name)
    .bind(&category_id)
    .bind(position)
    .bind(user_limit)
    .bind(bitrate)
    .bind(slowmode_secs)
    .bind(&password_hash)
    .bind(&cid)
    .bind(&guild)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let ch = Channel {
        id: cid.clone(),
        guild_id: guild.clone(),
        name,
        kind: existing.kind,
        category_id,
        position,
        user_limit,
        bitrate,
        slowmode_secs,
        has_password: password_hash.is_some(),
        is_private: existing.everyone_deny & crate::roles::PERM_VIEW_CHANNEL != 0,
    };
    crate::roles::log_audit(&s, &guild, &me, "channel.updated", Some(&cid), &ch.name).await;
    crate::roles::broadcast_channel_viewers(&s, &guild, &cid, "guild.channel_updated", &ch).await;
    Ok(Json(ch))
}

pub async fn delete_channel(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, cid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        crate::roles::PERM_MANAGE_CHANNELS,
        "missing Manage Channels permission",
    )
    .await?;
    crate::roles::require_channel_perm(
        &s,
        &guild,
        &cid,
        &me,
        crate::roles::PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;
    let existing: Option<(String,)> =
        sqlx::query_as("SELECT name FROM channels WHERE id = ? AND guild_id = ?")
            .bind(&cid)
            .bind(&guild)
            .fetch_optional(&s.db)
            .await?;
    let (cname,) = existing.ok_or(ApiError::NotFound)?;
    let viewers = crate::roles::connected_channel_viewers(&s, &guild, &cid).await;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let rooms = crate::media::rooms_for_deletion(&mut tx, &guild, Some(&cid)).await?;
    sqlx::query("DELETE FROM channels WHERE id = ? AND guild_id = ?")
        .bind(&cid)
        .bind(&guild)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    s.hub.remove_voice_channel_status(&cid).await;
    crate::media::close_rooms(&s, rooms).await;
    crate::roles::log_audit(&s, &guild, &me, "channel.deleted", Some(&cid), &cname).await;
    let payload = json!({ "guild_id": guild, "id": cid });
    for (uid, _) in viewers {
        s.hub.send(&uid, "guild.channel_deleted", &payload).await;
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct ChannelOrderItem {
    pub id: String,
    pub category_id: Option<String>,
    pub position: i64,
}

#[derive(Deserialize)]
pub struct ReorderChannelsBody {
    pub items: Vec<ChannelOrderItem>,
}

pub async fn reorder_channels(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<ReorderChannelsBody>,
) -> ApiResult<Json<Value>> {
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        crate::roles::PERM_MANAGE_CHANNELS,
        "missing Manage Channels permission",
    )
    .await?;
    if b.items.is_empty() || b.items.len() > 250 {
        return Err(ApiError::BadRequest("invalid channel reorder payload"));
    }
    for item in &b.items {
        crate::roles::require_channel_perm(
            &s,
            &guild,
            &item.id,
            &me,
            crate::roles::PERM_VIEW_CHANNEL,
            "cannot move a hidden channel",
        )
        .await?;
    }
    let mut tx = s.db.begin().await?;
    for item in &b.items {
        let cat = item
            .category_id
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty());
        if let Some(cat_id) = cat {
            let ok: Option<(i64,)> =
                sqlx::query_as("SELECT 1 FROM channel_categories WHERE id = ? AND guild_id = ?")
                    .bind(cat_id)
                    .bind(&guild)
                    .fetch_optional(&mut *tx)
                    .await?;
            if ok.is_none() {
                return Err(ApiError::BadRequest("category not found in this server"));
            }
        }
        let res = sqlx::query(
            "UPDATE channels SET category_id = ?, position = ? WHERE id = ? AND guild_id = ?",
        )
        .bind(cat)
        .bind(item.position.clamp(0, 10_000))
        .bind(&item.id)
        .bind(&guild)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::BadRequest("channel not found in this server"));
        }
    }
    tx.commit().await?;
    crate::roles::log_audit(
        &s,
        &guild,
        &me,
        "channels.reordered",
        None,
        &format!("{} channels", b.items.len()),
    )
    .await;
    broadcast_guild(
        &s,
        &guild,
        "guild.channels_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(sqlx::FromRow)]
struct MemberRow {
    hidden: bool,
    nickname: Option<String>,
    guild_avatar_key: Option<String>,
    id: String,
    username: String,
    is_bot: i64,
    role: String,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    bio: Option<String>,
    banner_updated_at: Option<i64>,
    presence_status: String,
    joined_at: i64,
    server_muted: i64,
    server_deafened: i64,
    timed_out_until: Option<i64>,
}

#[derive(serde::Deserialize)]
pub struct NicknameBody {
    nickname: String,
}

pub async fn set_nickname(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, target)): Path<(String, String)>,
    Json(body): Json<NicknameBody>,
) -> ApiResult<Json<Value>> {
    use crate::roles;
    roles::require_perm(
        &s,
        &guild,
        &me,
        roles::PERM_MANAGE_NICKNAMES,
        "missing Manage Nicknames permission",
    )
    .await?;
    if me != target && !roles::can_act_on(&s, &guild, &me, &target).await? {
        return Err(ApiError::Forbidden("cannot rename this member"));
    }
    let name = body.nickname.trim();
    if name.chars().count() > 32 || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("invalid nickname"));
    }
    let nickname = (!name.is_empty()).then_some(name);
    let result =
        sqlx::query("UPDATE guild_members SET nickname = ? WHERE guild_id = ? AND user_id = ?")
            .bind(nickname)
            .bind(&guild)
            .bind(&target)
            .execute(&s.db)
            .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::BadRequest("unknown member"));
    }
    let event = json!({"guild_id": guild, "user_id": target, "nickname": nickname});
    roles::broadcast_roster_viewers(&s, &guild, Some(&target), "guild.nickname", &event).await;
    Ok(Json(event))
}

/// Keep the caller's own membership available for permission checks and profile settings.
pub(crate) async fn can_list_members(s: &AppState, guild: &str, me: &str) -> ApiResult<bool> {
    let hidden: bool = sqlx::query_scalar(
        "SELECT g.hide_members FROM guilds g JOIN guild_members m ON m.guild_id = g.id
         WHERE g.id = ? AND m.user_id = ?",
    )
    .bind(guild)
    .bind(me)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::Forbidden("not a member"))?;
    if !hidden {
        return Ok(true);
    }
    let perms = crate::roles::effective_permissions(s, guild, me)
        .await?
        .unwrap_or(0);
    Ok(crate::roles::has_perm(
        perms,
        crate::roles::PERM_MANAGE_SERVER,
    ))
}

#[derive(Deserialize)]
pub struct VisibilityBody {
    hidden: bool,
}

pub async fn set_member_visibility(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, target)): Path<(String, String)>,
    Json(body): Json<VisibilityBody>,
) -> ApiResult<Json<Value>> {
    use crate::roles;
    roles::require_perm(
        &s,
        &guild,
        &me,
        roles::PERM_MANAGE_SERVER,
        "Manage Server required",
    )
    .await?;
    if !roles::can_act_on(&s, &guild, &me, &target).await? {
        return Err(ApiError::Forbidden(
            "cannot change this member's visibility",
        ));
    }
    let result =
        sqlx::query("UPDATE guild_members SET hidden = ? WHERE guild_id = ? AND user_id = ?")
            .bind(body.hidden)
            .bind(&guild)
            .bind(&target)
            .execute(&s.db)
            .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    broadcast_guild(
        &s,
        &guild,
        "guild.roster_changed",
        &json!({"guild_id":guild}),
    )
    .await;
    Ok(Json(json!({"hidden":body.hidden})))
}

pub(crate) async fn roster_manager(s: &AppState, guild: &str, me: &str) -> ApiResult<bool> {
    Ok(crate::roles::effective_permissions(s, guild, me)
        .await?
        .is_some_and(|p| crate::roles::has_perm(p, crate::roles::PERM_MANAGE_SERVER)))
}

pub async fn list_members(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Query(page): Query<crate::pagination::CursorQuery>,
) -> ApiResult<Json<Value>> {
    let full = can_list_members(&s, &guild, &me).await?;
    let manager = roster_manager(&s, &guild, &me).await?;
    let only_user = (!full).then_some(me.as_str());
    let rows: Vec<MemberRow> = sqlx::query_as(
        "SELECT m.hidden, u.id, u.username, m.nickname, m.avatar_key AS guild_avatar_key, u.is_bot, m.role, u.status_text, u.avatar_updated_at, u.bio, u.banner_updated_at,
                u.presence_status, m.joined_at, m.server_muted, m.server_deafened, m.timed_out_until
         FROM guild_members m JOIN users u ON u.id = m.user_id
         WHERE m.guild_id = ? AND (?2 IS NULL OR m.user_id = ?2) AND (?3 OR NOT m.hidden OR m.user_id = ?4)
         ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, u.username",
    )
    .bind(&guild)
    .bind(only_user)
    .bind(manager)
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    let (default_perms, mut role_tags, extra_perms) =
        crate::roles::load_guild_member_roles(&s, &guild, only_user).await?;
    let now_ts = now();
    let mut out = Vec::with_capacity(rows.len());
    for m in rows {
        let roles = role_tags.remove(&m.id).unwrap_or_default();
        let perms = if m.role == "owner" || m.role == "admin" {
            crate::roles::PERM_ALL
        } else {
            let combined = default_perms | extra_perms.get(&m.id).copied().unwrap_or(0);
            if (combined & crate::roles::PERM_ADMINISTRATOR) != 0 {
                crate::roles::PERM_ALL
            } else {
                combined
            }
        };
        let pub_status = if m.id == me && s.hub.is_connected(&m.id).await {
            m.presence_status.clone()
        } else {
            s.hub.public_presence(&m.id, Some(&m.presence_status)).await
        };
        let online = pub_status != "offline";
        let activity = if online {
            s.hub.get_activity(&m.id).await
        } else {
            None
        };
        let timed_out_until = m.timed_out_until.filter(|&u| u > now_ts);
        out.push(json!({
            "id": m.id,
            "username": m.username,
            "nickname": m.nickname,
            "hidden": m.hidden && manager,
            "is_bot": m.is_bot != 0,
            "role": m.role,
            "roles": roles,
            "permissions": perms,
            "joined_at": m.joined_at,
            "server_muted": m.server_muted != 0,
            "server_deafened": m.server_deafened != 0,
            "timed_out_until": timed_out_until,
            "online": online,
            "presence_status": pub_status,
            "status_text": m.status_text,
            "avatar_updated_at": m.avatar_updated_at,
            "guild_avatar_key": m.guild_avatar_key,
            "bio": m.bio,
            "banner_updated_at": m.banner_updated_at,
            "activity": activity,
        }));
    }
    Ok(Json(crate::pagination::respond_maybe_paginated(
        out,
        &page,
        50,
        200,
        |v| v["joined_at"].as_i64().unwrap_or(0),
        |v| v["id"].as_str().unwrap_or(""),
    )?))
}

#[derive(Deserialize)]
pub struct RoleBody {
    role: String,
}

pub async fn set_member_role(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, target)): Path<(String, String)>,
    Json(b): Json<RoleBody>,
) -> ApiResult<Json<Value>> {
    let my_role = member_role(&s, &guild, &me).await?;
    if my_role.as_deref() != Some("owner") {
        return Err(ApiError::Forbidden(
            "only the server owner can manage roles",
        ));
    }
    if target == me {
        return Err(ApiError::BadRequest("cannot change the owner's role"));
    }
    if b.role != "admin" && b.role != "member" {
        return Err(ApiError::BadRequest("role must be 'admin' or 'member'"));
    }
    let before_vis = crate::roles::snapshot_connected_visibility(&s, &guild, Some(&target)).await;
    let r = sqlx::query("UPDATE guild_members SET role = ? WHERE guild_id = ? AND user_id = ?")
        .bind(&b.role)
        .bind(&guild)
        .bind(&target)
        .execute(&s.db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    crate::roles::apply_visibility_diffs(&s, &guild, before_vis).await;
    crate::roles::broadcast_roster_viewers(
        &s,
        &guild,
        Some(&target),
        "guild.member_role",
        &json!({ "guild_id": guild, "user_id": target, "role": b.role }),
    )
    .await;
    Ok(Json(json!({ "role": b.role })))
}

#[derive(Deserialize)]
pub struct KickQuery {
    #[serde(default)]
    ban: bool,
    reason: Option<String>,
    delete_message_secs: Option<i64>,
}

pub async fn kick_member(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, target)): Path<(String, String)>,
    Query(q): Query<KickQuery>,
) -> ApiResult<Json<Value>> {
    if target == me {
        return Err(ApiError::BadRequest(
            "cannot kick yourself; leave the server instead",
        ));
    }
    let req_perm = if q.ban {
        crate::roles::PERM_BAN_MEMBERS
    } else {
        crate::roles::PERM_KICK_MEMBERS
    };
    crate::roles::require_perm(
        &s,
        &guild,
        &me,
        req_perm,
        "insufficient permissions to remove this member",
    )
    .await?;
    member_role(&s, &guild, &target)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !crate::roles::can_act_on(&s, &guild, &me, &target).await? {
        return Err(ApiError::Forbidden(
            "insufficient permissions to remove this member",
        ));
    }
    let reason: String = q
        .reason
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .chars()
        .take(200)
        .collect();
    let del_secs = if q.ban {
        q.delete_message_secs.unwrap_or(0).clamp(0, 7 * 24 * 3600)
    } else {
        0
    };

    let mut deleted_msgs: Vec<(String, String, Option<String>)> = Vec::new();
    let mut tx = s.db.begin().await?;
    sqlx::query("DELETE FROM guild_members WHERE guild_id = ? AND user_id = ?")
        .bind(&guild)
        .bind(&target)
        .execute(&mut *tx)
        .await?;
    if q.ban {
        sqlx::query(
            "INSERT OR REPLACE INTO guild_bans (guild_id, user_id, reason, banned_by, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&guild)
        .bind(&target)
        .bind(&reason)
        .bind(&me)
        .bind(now())
        .execute(&mut *tx)
        .await?;

        if del_secs > 0 {
            let cutoff = now() - del_secs;
            deleted_msgs = sqlx::query_as(
                "SELECT m.id, m.channel_id, m.attachment_id
                 FROM messages m JOIN channels c ON c.id = m.channel_id
                 WHERE c.guild_id = ? AND m.author_id = ? AND m.created_at >= ?",
            )
            .bind(&guild)
            .bind(&target)
            .bind(cutoff)
            .fetch_all(&mut *tx)
            .await?;

            for (mid, _, _) in &deleted_msgs {
                sqlx::query("DELETE FROM messages WHERE id = ?")
                    .bind(mid)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    tx.commit().await?;

    let deleted_count = deleted_msgs.len();
    for (mid, cid, att_id) in deleted_msgs {
        crate::uploads::cleanup_message_attachments(&s, "channel", &mid, att_id.as_deref()).await;
        crate::roles::broadcast_channel_viewers(
            &s,
            &guild,
            &cid,
            "message.deleted",
            &json!({ "id": mid, "channel_id": cid }),
        )
        .await;
    }

    if let Some(old) = s.hub.voice_leave(&target, None).await {
        if old.guild_id == guild {
            crate::media::evict(&s, &old.channel_id, &old.user_id).await;
            broadcast_voice(&s, &guild, &old, false).await;
        } else {
            s.hub.voice_join(old).await;
        }
    }
    let payload = json!({ "guild_id": guild, "user_id": target, "kicked": true, "banned": q.ban });
    let audit_detail = match (reason.is_empty(), deleted_count) {
        (true, 0) => String::new(),
        (false, 0) => reason.clone(),
        (true, n) => format!("deleted {n} recent msg(s)"),
        (false, n) => format!("{reason} (deleted {n} recent msg(s))"),
    };
    crate::roles::log_audit(
        &s,
        &guild,
        &me,
        if q.ban {
            "member.banned"
        } else {
            "member.kicked"
        },
        Some(&target),
        &audit_detail,
    )
    .await;
    crate::roles::broadcast_roster_viewers(
        &s,
        &guild,
        Some(&target),
        "guild.member_left",
        &payload,
    )
    .await;
    s.hub.send(&target, "guild.member_left", &payload).await;
    Ok(Json(
        json!({ "removed": true, "banned": q.ban, "deleted_messages": deleted_count }),
    ))
}

pub async fn online_summary(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Value>> {
    let full = can_list_members(&s, &guild, &me).await?;
    let manager = roster_manager(&s, &guild, &me).await?;
    let rows: Vec<(String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT u.id, u.username, u.avatar_updated_at, u.presence_status
         FROM guild_members m JOIN users u ON u.id = m.user_id
         WHERE m.guild_id = ? AND (? OR NOT m.hidden) ORDER BY u.username COLLATE NOCASE",
    )
    .bind(&guild)
    .bind(manager)
    .fetch_all(&s.db)
    .await?;
    let mut sample = Vec::new();
    let mut online = 0;
    for (id, username, avatar, pref) in &rows {
        let status = s.hub.public_presence(id, Some(pref)).await;
        if status != "offline" {
            online += 1;
            if full && sample.len() < 6 {
                sample.push(json!({"id": id, "username": username, "avatar_updated_at": avatar, "presence_status": status}));
            }
        }
    }
    Ok(Json(
        json!({"total": rows.len(), "online": online, "members": sample}),
    ))
}

pub async fn voice_snapshot(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Vec<crate::hub::VoiceState>>> {
    if !is_member(&s, &guild, &me).await? {
        return Err(ApiError::Forbidden("not a member"));
    }
    let all = s.hub.voice_in_guild(&guild).await;
    let mut visible = Vec::with_capacity(all.len());
    // Everyone in the same room shares the viewer's permission check for this snapshot.
    let mut visibility = std::collections::HashMap::new();
    for vs in all {
        let can_view = match visibility.get(&vs.channel_id) {
            Some(&allowed) => allowed,
            None => {
                let allowed =
                    crate::roles::effective_channel_permissions(&s, &guild, &vs.channel_id, &me)
                        .await?
                        .is_some_and(|p| {
                            crate::roles::has_perm(p, crate::roles::PERM_VIEW_CHANNEL)
                        });
                visibility.insert(vs.channel_id.clone(), allowed);
                allowed
            }
        };
        if can_view {
            visible.push(vs);
        }
    }
    Ok(Json(visible))
}

#[derive(Deserialize)]
pub struct VoiceChannelStatusIn {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub thumbnail: Option<String>,
    #[serde(default)]
    pub clear_thumbnail: bool,
}

fn validate_stream_thumbnail_data_url(raw: &str) -> Result<(), ApiError> {
    use base64::Engine as _;
    if raw.len() > 65_536 {
        return Err(ApiError::BadRequest(
            "thumbnail must be a JPEG or WebP data URL under 64 KiB",
        ));
    }
    let (is_jpeg, b64) = if let Some(rest) = raw.strip_prefix("data:image/jpeg;base64,") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("data:image/webp;base64,") {
        (false, rest)
    } else {
        return Err(ApiError::BadRequest(
            "thumbnail must be a JPEG or WebP data URL under 64 KiB",
        ));
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| ApiError::BadRequest("invalid base64 in thumbnail data URL"))?;
    let valid_magic = if is_jpeg {
        bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
    } else {
        bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
    };
    if !valid_magic {
        return Err(ApiError::BadRequest(
            "thumbnail payload is not a valid JPEG or WebP image",
        ));
    }
    Ok(())
}

// Push previews under the same channel and password checks as the HTTP snapshot.
async fn broadcast_voice_status(
    s: &AppState,
    guild_id: &str,
    snap: &crate::hub::VoiceChannelStatus,
) {
    use crate::roles::{GuildPermCache, PERM_MANAGE_CHANNELS, PERM_VIEW_CHANNEL, has_perm};
    let id = &snap.channel_id;
    let Ok(locked) = sqlx::query_scalar::<_, bool>(
        "SELECT password_hash IS NOT NULL FROM channels WHERE id = ? AND guild_id = ?",
    )
    .bind(id)
    .bind(guild_id)
    .fetch_one(&s.db)
    .await
    else {
        return;
    };
    let Ok(cache) = GuildPermCache::load(s, guild_id, Some(id)).await else {
        return;
    };
    for uid in cache.member_ids() {
        let Some(perms) = cache.channel_perms(uid, id) else {
            continue;
        };
        if !has_perm(perms, PERM_VIEW_CHANNEL) || !s.hub.is_connected(uid).await {
            continue;
        }
        if locked
            && !has_perm(perms, PERM_MANAGE_CHANNELS)
            && !s.hub.has_voice_pass(uid, id, now()).await
        {
            continue;
        }
        s.hub.send(uid, "voice.channel_status", snap).await;
    }
}

/// V07: Returns voice channel status and pre-Watch stream thumbnails strictly for authorized viewers.
pub async fn get_voice_channel_status(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel_id): Path<String>,
) -> ApiResult<Json<crate::hub::VoiceChannelStatus>> {
    let c = channel_info(&s, &channel_id, &me).await?;
    if c.kind != "voice" {
        return Err(ApiError::BadRequest("not a voice channel"));
    }
    let perms = crate::roles::require_channel_perm(
        &s,
        &c.guild_id,
        &channel_id,
        &me,
        crate::roles::PERM_VIEW_CHANNEL,
        "cannot view this voice channel",
    )
    .await?;
    if c.has_password
        && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_CHANNELS)
        && !s.hub.has_voice_pass(&me, &channel_id, now()).await
    {
        return Err(ApiError::Forbidden("voice channel password required"));
    }
    Ok(Json(s.hub.get_voice_channel_status(&channel_id).await))
}

/// V07: Updates voice channel status text and/or caller's pre-Watch stream thumbnail, broadcasting
/// only to users with `PERM_VIEW_CHANNEL`. Rejects plaintext thumbnails in E2EE encrypted guilds
/// and requires active voice membership for thumbnail uploads.
pub async fn set_voice_channel_status(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel_id): Path<String>,
    Json(body): Json<VoiceChannelStatusIn>,
) -> ApiResult<Json<crate::hub::VoiceChannelStatus>> {
    s.action_limiter.check_message(&me)?;
    let c = channel_info(&s, &channel_id, &me).await?;
    if c.kind != "voice" {
        return Err(ApiError::BadRequest("not a voice channel"));
    }
    let perms = crate::roles::effective_channel_permissions(&s, &c.guild_id, &channel_id, &me)
        .await?
        .unwrap_or(0);
    if !crate::roles::has_perm(perms, crate::roles::PERM_VIEW_CHANNEL) {
        return Err(ApiError::Forbidden("cannot view this voice channel"));
    }
    if !crate::roles::has_perm(perms, crate::roles::PERM_VOICE_CONNECT)
        && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_CHANNELS)
    {
        return Err(ApiError::Forbidden(
            "missing Connect or Manage Channels permission",
        ));
    }
    if c.has_password
        && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_CHANNELS)
        && !s.hub.has_voice_pass(&me, &channel_id, now()).await
    {
        return Err(ApiError::Forbidden("voice channel password required"));
    }

    if let Some(raw_status) = body.status {
        let trimmed = raw_status.trim();
        if trimmed.chars().count() > 120 {
            return Err(ApiError::BadRequest(
                "voice channel status must be at most 120 characters",
            ));
        }
        let next = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        s.hub.set_voice_channel_status(&channel_id, next, &me).await;
    }

    if body.clear_thumbnail {
        s.hub.set_stream_thumbnail(&channel_id, &me, None).await;
    } else if let Some(thumb) = body.thumbnail {
        let trimmed = thumb.trim();
        if trimmed.is_empty() {
            s.hub.set_stream_thumbnail(&channel_id, &me, None).await;
        } else {
            if guild_is_encrypted(&s, &c.guild_id).await? {
                return Err(ApiError::BadRequest(
                    "plaintext stream thumbnails are disabled in E2EE encrypted servers",
                ));
            }
            let in_channel = s
                .hub
                .voice_get(&me)
                .await
                .is_some_and(|v| v.channel_id == channel_id);
            if !in_channel {
                return Err(ApiError::Forbidden(
                    "must be connected to this voice channel to publish a stream thumbnail",
                ));
            }
            validate_stream_thumbnail_data_url(trimmed)?;
            s.hub
                .set_stream_thumbnail(&channel_id, &me, Some(trimmed.to_string()))
                .await;
        }
    }

    let snapshot = s.hub.get_voice_channel_status(&channel_id).await;
    broadcast_voice_status(&s, &c.guild_id, &snapshot).await;
    Ok(Json(snapshot))
}

async fn channel_row_info(s: &AppState, channel: &str, user: &str) -> ApiResult<ChannelRow> {
    let c: ChannelRow = sqlx::query_as(
        "SELECT id, guild_id, name, kind, category_id, position, user_limit, bitrate, slowmode_secs, password_hash,
                COALESCE((SELECT o.deny_perms FROM channel_overrides o JOIN guild_roles r ON r.id = o.role_id
                          WHERE o.channel_id = channels.id AND r.is_default = 1), 0) AS everyone_deny
         FROM channels WHERE id = ?",
    )
    .bind(channel)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    crate::roles::require_channel_perm(
        s,
        &c.guild_id,
        channel,
        user,
        crate::roles::PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;
    Ok(c)
}

async fn channel_info(s: &AppState, channel: &str, user: &str) -> ApiResult<Channel> {
    Ok(channel_row_info(s, channel, user).await?.into_out())
}

// ---------- messages ----------

#[derive(Serialize, Deserialize, Clone)]
pub struct MessageOut {
    pub id: String,
    pub channel_id: String,
    pub author_id: String,
    pub author: String,
    pub author_avatar_updated_at: Option<i64>,
    #[serde(default)]
    pub author_is_bot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<crate::webhooks::MasqueradeOut>,
    pub content: String,
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub pinned_at: Option<i64>,
    pub thread_id: Option<String>,
    pub thread_count: i64,
    pub attachment: Option<crate::uploads::AttachmentOut>,
    pub attachments: Vec<crate::uploads::AttachmentOut>,
    pub reply_to: Option<crate::rich::ReplyRef>,
    pub reactions: Vec<crate::rich::ReactionOut>,
    pub legacy_plaintext: bool,
    pub encryption_version: i64,
    pub e2ee_epoch: Option<i64>,
    pub sender_device_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct MessageRow {
    id: String,
    channel_id: String,
    author_id: String,
    author: String,
    author_avatar_updated_at: Option<i64>,
    author_is_bot: i64,
    webhook_id: Option<String>,
    masquerade_name: Option<String>,
    masquerade_avatar: Option<String>,
    masquerade_color: Option<String>,
    content: String,
    created_at: i64,
    edited_at: Option<i64>,
    pinned_at: Option<i64>,
    thread_id: Option<String>,
    thread_count: i64,
    att_id: Option<String>,
    att_filename: Option<String>,
    att_mime: Option<String>,
    att_size: Option<i64>,
    rep_id: Option<String>,
    rep_author: Option<String>,
    rep_content: Option<String>,
    legacy_plaintext: bool,
    encryption_version: i64,
    e2ee_epoch: Option<i64>,
    sender_device_id: Option<String>,
    rep_enc_ver: Option<i64>,
}

impl MessageRow {
    fn into_out(
        self,
        reactions: Vec<crate::rich::ReactionOut>,
        mut attachments: Vec<crate::uploads::AttachmentOut>,
    ) -> MessageOut {
        if attachments.is_empty()
            && let (Some(id), Some(filename), Some(mime), Some(size)) =
                (self.att_id, self.att_filename, self.att_mime, self.att_size)
        {
            attachments.push(crate::uploads::AttachmentOut {
                id,
                filename,
                mime,
                size,
                width: None,
                height: None,
                thumbhash_b64: None,
                spoiler: false,
                has_preview: false,
            });
        }
        let attachment = attachments.first().cloned();
        // Never slice encrypted ciphertext in reply_to; client resolves decrypted snippet locally.
        let reply_to = if self.rep_enc_ver.unwrap_or(0) > 0 {
            match (self.rep_id, self.rep_author) {
                (Some(id), Some(author)) => Some(crate::rich::ReplyRef {
                    id,
                    author,
                    content: String::new(),
                }),
                _ => None,
            }
        } else {
            crate::rich::make_reply_ref(self.rep_id, self.rep_author, self.rep_content)
        };
        let masquerade = if self.masquerade_name.is_some()
            || self.masquerade_avatar.is_some()
            || self.masquerade_color.is_some()
        {
            Some(crate::webhooks::MasqueradeOut {
                name: self.masquerade_name.clone(),
                avatar: self.masquerade_avatar,
                color: self.masquerade_color,
            })
        } else {
            None
        };
        let display_author = self.masquerade_name.unwrap_or(self.author);
        MessageOut {
            id: self.id,
            channel_id: self.channel_id,
            author_id: self.author_id,
            author: display_author,
            author_avatar_updated_at: self.author_avatar_updated_at,
            author_is_bot: self.author_is_bot != 0,
            webhook_id: self.webhook_id,
            masquerade,
            content: self.content,
            created_at: self.created_at,
            edited_at: self.edited_at,
            pinned_at: self.pinned_at,
            thread_id: self.thread_id,
            thread_count: self.thread_count,
            attachment,
            attachments,
            reply_to,
            reactions,
            legacy_plaintext: self.legacy_plaintext,
            encryption_version: self.encryption_version,
            e2ee_epoch: self.e2ee_epoch,
            sender_device_id: self.sender_device_id,
        }
    }
}

async fn guild_is_encrypted(s: &AppState, guild_id: &str) -> ApiResult<bool> {
    let r: Option<(i64,)> = sqlx::query_as("SELECT is_encrypted FROM guilds WHERE id = ?")
        .bind(guild_id)
        .fetch_optional(&s.db)
        .await?;
    Ok(r.is_some_and(|(v,)| v != 0))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    before: Option<i64>,
    after: Option<i64>,
    before_id: Option<String>,
    after_id: Option<String>,
    nearby: Option<String>,
    limit: Option<i64>,
    q: Option<String>,
}

const CHANNEL_MSG_SELECT: &str =
    "SELECT m.id, m.channel_id, m.author_id, u.username AS author, u.avatar_updated_at AS author_avatar_updated_at,
            u.is_bot AS author_is_bot, m.webhook_id, m.masquerade_name, m.masquerade_avatar, m.masquerade_color,
            m.content, m.created_at, m.edited_at, m.pinned_at,
            t.id AS thread_id, COALESCE((SELECT COUNT(*) FROM thread_messages tm WHERE tm.thread_id = t.id), 0) AS thread_count,
            a.id AS att_id, a.filename AS att_filename, a.mime AS att_mime, a.size AS att_size,
            rm.id AS rep_id, COALESCE(rm.masquerade_name, ru.username) AS rep_author, rm.content AS rep_content,
            m.legacy_plaintext, m.encryption_version, m.e2ee_epoch, m.sender_device_id, rm.encryption_version AS rep_enc_ver
     FROM messages m
     JOIN users u ON u.id = m.author_id
     LEFT JOIN threads t ON t.parent_message_id = m.id
     LEFT JOIN attachments a ON a.id = m.attachment_id
     LEFT JOIN messages rm ON rm.id = m.reply_to_id
     LEFT JOIN users ru ON ru.id = rm.author_id";

pub async fn list_messages(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Vec<MessageOut>>> {
    let c = channel_info(&s, &channel, &me).await?;
    if c.kind != "text" && c.kind != "voice" {
        return Err(ApiError::BadRequest("not a text or voice channel"));
    }
    crate::roles::require_channel_perm(
        &s,
        &c.guild_id,
        &channel,
        &me,
        crate::roles::PERM_VIEW_CHANNEL,
        "cannot view this channel",
    )
    .await?;
    let is_enc = guild_is_encrypted(&s, &c.guild_id).await?;
    let search = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty());
    if is_enc && search.is_some() {
        return Err(ApiError::BadRequest(
            "server-side search is disabled in encrypted servers; use local client search",
        ));
    }
    let lim = q.limit.unwrap_or(50).clamp(1, 100);

    let rows: Vec<MessageRow> = if let Some(nearby_id) =
        q.nearby.as_deref().map(str::trim).filter(|v| !v.is_empty())
    {
        let target: Option<(i64, i64)> = sqlx::query_as(
            "SELECT created_at, rowid FROM messages WHERE id = ? AND channel_id = ?",
        )
        .bind(nearby_id)
        .bind(&channel)
        .fetch_optional(&s.db)
        .await?;
        let (t_ts, t_rowid) = target.ok_or(ApiError::NotFound)?;
        let eff_lim = lim.max(3);
        let half_before = eff_lim / 2;
        let half_after = eff_lim - half_before - 1;

        let mut before_rows: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CHANNEL_MSG_SELECT}
             WHERE m.channel_id = ? AND (m.created_at < ? OR (m.created_at = ? AND m.rowid <= ?))
             ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
        )))
        .bind(&channel)
        .bind(t_ts)
        .bind(t_ts)
        .bind(t_rowid)
        .bind(half_before + 1)
        .fetch_all(&s.db)
        .await?;
        before_rows.reverse();

        let after_rows: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CHANNEL_MSG_SELECT}
             WHERE m.channel_id = ? AND (m.created_at > ? OR (m.created_at = ? AND m.rowid > ?))
             ORDER BY m.created_at ASC, m.rowid ASC LIMIT ?"
        )))
        .bind(&channel)
        .bind(t_ts)
        .bind(t_ts)
        .bind(t_rowid)
        .bind(half_after)
        .fetch_all(&s.db)
        .await?;

        before_rows.extend(after_rows);
        before_rows
    } else if let Some(term) = search {
        if term.chars().count() > 100 {
            return Err(ApiError::BadRequest("search query too long"));
        }
        // S08: Use FTS5 unicode61 index for Persian & English word queries, falling back to
        // escaped LIKE for pure-punctuation queries; always exclude encrypted messages.
        let fts_tokens: Vec<String> = term
            .split(|c: char| !c.is_alphanumeric())
            .filter(|tok| !tok.is_empty())
            .take(8)
            .map(|tok| format!("\"{}\"*", tok.replace('"', "")))
            .collect();
        let mut r: Vec<MessageRow> = if !fts_tokens.is_empty() {
            let fts_query = fts_tokens.join(" ");
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{CHANNEL_MSG_SELECT}
                 JOIN messages_fts ON messages_fts.rowid = m.rowid
                 WHERE m.channel_id = ?
                   AND m.encryption_version = 0
                   AND (m.created_at, m.rowid) < (?, COALESCE((SELECT rowid FROM messages WHERE id = ?), 0))
                   AND messages_fts MATCH ?
                 ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
            )))
            .bind(&channel)
            .bind(q.before.unwrap_or(i64::MAX))
            .bind(&q.before_id)
            .bind(fts_query)
            .bind(lim)
            .fetch_all(&s.db)
            .await?
        } else {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{CHANNEL_MSG_SELECT}
                 WHERE m.channel_id = ?
                   AND m.encryption_version = 0
                   AND (m.created_at, m.rowid) < (?, COALESCE((SELECT rowid FROM messages WHERE id = ?), 0))
                   AND m.content LIKE ? ESCAPE '\\'
                 ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
            )))
            .bind(&channel)
            .bind(q.before.unwrap_or(i64::MAX))
            .bind(&q.before_id)
            .bind(crate::rich::escape_like(term))
            .bind(lim)
            .fetch_all(&s.db)
            .await?
        };
        r.reverse();
        r
    } else if let Some(after_ts) = q.after {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CHANNEL_MSG_SELECT}
             WHERE m.channel_id = ? AND (m.created_at, m.rowid) > (?, COALESCE((SELECT rowid FROM messages WHERE id = ?), 9223372036854775807))
             ORDER BY m.created_at ASC, m.rowid ASC LIMIT ?"
        )))
        .bind(&channel)
        .bind(after_ts)
        .bind(&q.after_id)
        .bind(lim)
        .fetch_all(&s.db)
        .await?
    } else {
        let mut r: Vec<MessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CHANNEL_MSG_SELECT}
             WHERE m.channel_id = ? AND (m.created_at, m.rowid) < (?, COALESCE((SELECT rowid FROM messages WHERE id = ?), 0))
             ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
        )))
        .bind(&channel)
        .bind(q.before.unwrap_or(i64::MAX))
        .bind(&q.before_id)
        .bind(lim)
        .fetch_all(&s.db)
        .await?;
        r.reverse();
        r
    };
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let mut rx_map = crate::rich::load_reactions(&s, false, &ids, &me).await?;
    let mut att_map = crate::uploads::load_message_attachments_map(&s, "channel", &ids).await?;
    let out = rows
        .into_iter()
        .map(|r| {
            let rx = rx_map.remove(&r.id).unwrap_or_default();
            let atts = att_map.remove(&r.id).unwrap_or_default();
            r.into_out(rx, atts)
        })
        .collect();
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct NewMessage {
    #[serde(default)]
    content: String,
    #[serde(default)]
    attachment_id: Option<String>,
    #[serde(default)]
    attachment_ids: Vec<String>,
    #[serde(default)]
    reply_to_id: Option<String>,
    #[serde(default)]
    masquerade: Option<crate::webhooks::MasqueradeIn>,
    #[serde(default)]
    encryption_version: i64,
    #[serde(default)]
    e2ee_epoch: Option<i64>,
    #[serde(default)]
    sender_device_id: Option<String>,
}

async fn load_channel_reply(
    s: &AppState,
    channel: &str,
    reply_id: &str,
) -> ApiResult<crate::rich::ReplyRef> {
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT m.id, COALESCE(m.masquerade_name, u.username), m.content, m.encryption_version FROM messages m JOIN users u ON u.id = m.author_id
         WHERE m.id = ? AND m.channel_id = ?",
    )
    .bind(reply_id)
    .bind(channel)
    .fetch_optional(&s.db)
    .await?;
    let (id, author, content, enc_ver) = row.ok_or(ApiError::BadRequest(
        "referenced message not found in this channel",
    ))?;
    if enc_ver > 0 {
        return Ok(crate::rich::ReplyRef {
            id,
            author,
            content: String::new(),
        });
    }
    Ok(
        crate::rich::make_reply_ref(Some(id), Some(author), Some(content))
            .expect("id and author present"),
    )
}

pub async fn post_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
    Path(channel): Path<String>,
    Json(b): Json<NewMessage>,
) -> ApiResult<Json<MessageOut>> {
    let scope_key = format!("channel_msg:{channel}");
    let idemp_key = match s.idempotency.begin(&me, &scope_key, &headers).await? {
        crate::unreads::IdempCheck::Cached(v) => {
            let cached: MessageOut =
                serde_json::from_value(v).map_err(|e| ApiError::Internal(e.to_string()))?;
            return Ok(Json(cached));
        }
        crate::unreads::IdempCheck::Proceed(k) => Some(k),
        crate::unreads::IdempCheck::NoKey => None,
    };

    let res = post_message_inner(&s, &me, channel, b, None).await;
    if let Some(ref k) = idemp_key {
        match &res {
            Ok(msg) => s.idempotency.complete(&me, &scope_key, k, msg).await,
            Err(_) => s.idempotency.abort(&me, &scope_key, k).await,
        }
    }
    Ok(Json(res?))
}

pub(crate) async fn post_message_inner(
    s: &AppState,
    me: &str,
    channel: String,
    b: NewMessage,
    receipt: Option<&crate::hybrid::Commit>,
) -> ApiResult<MessageOut> {
    let c = channel_info(s, &channel, me).await?;
    if c.kind != "text" && c.kind != "voice" {
        return Err(ApiError::BadRequest("not a text or voice channel"));
    }
    s.action_limiter.check_message(me)?;
    let perms = crate::roles::require_channel_perm(
        s,
        &c.guild_id,
        &channel,
        me,
        crate::roles::PERM_SEND_MESSAGES,
        "missing Send Messages permission",
    )
    .await?;
    crate::roles::check_not_timed_out(s, &c.guild_id, me).await?;
    crate::governance::check_verification_level(s, &c.guild_id, me, perms).await?;

    let is_enc = guild_is_encrypted(s, &c.guild_id).await?;
    let content = b.content.trim();
    let resolved_mentions = if is_enc {
        if b.encryption_version != 1 {
            return Err(ApiError::BadRequest(
                "encrypted server requires PQ-E2EE envelope (encryption_version = 1)",
            ));
        }
        if content.len() > 24_000 {
            return Err(ApiError::BadRequest(
                "encrypted message payload exceeds maximum size",
            ));
        }
        crate::parser::ResolvedGuildMentions::default()
    } else {
        if content.len() > 4000 {
            return Err(ApiError::BadRequest(
                "message must be at most 4000 characters",
            ));
        }
        let m = crate::parser::resolve_guild_mentions(s, &c.guild_id, content).await?;
        if m.mentions_everyone
            && !crate::roles::has_perm(perms, crate::roles::PERM_MENTION_EVERYONE)
        {
            return Err(ApiError::Forbidden("missing Mention Everyone permission"));
        }
        crate::server_pro::check_automod(s, &c.guild_id, me, content).await?;
        m
    };
    if (b.attachment_id.is_some() || !b.attachment_ids.is_empty())
        && !crate::roles::has_perm(perms, crate::roles::PERM_ATTACH_FILES)
    {
        return Err(ApiError::Forbidden(
            "missing Attach Files permission in this channel",
        ));
    }
    if receipt.is_none()
        && c.slowmode_secs > 0
        && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_MESSAGES)
        && !crate::roles::has_perm(perms, crate::roles::PERM_MANAGE_CHANNELS)
    {
        let last_ts: Option<i64> = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT MAX(created_at) FROM messages WHERE channel_id = ? AND author_id = ?",
        )
        .bind(&channel)
        .bind(me)
        .fetch_one(&s.db)
        .await?;
        if let Some(last) = last_ts
            && now() - last < c.slowmode_secs
        {
            return Err(ApiError::BadRequest(
                "slowmode is active; please wait before sending another message",
            ));
        }
    }
    let attachments = crate::uploads::resolve_and_verify_attachments(
        s,
        me,
        "channel",
        &channel,
        b.attachment_id.as_deref(),
        &b.attachment_ids,
    )
    .await?;
    let attachment = attachments.first().cloned();
    let reply_to = match b.reply_to_id.as_deref() {
        Some(rid) if !rid.is_empty() => Some(load_channel_reply(s, &channel, rid).await?),
        _ => None,
    };
    if content.is_empty() && attachments.is_empty() {
        return Err(ApiError::BadRequest("message must not be empty"));
    }
    let masquerade = crate::webhooks::validate_masquerade(b.masquerade.as_ref())?;
    if masquerade.is_some() {
        if is_enc {
            return Err(ApiError::BadRequest(
                "masquerade is disabled in Post-Quantum E2EE servers",
            ));
        }
        if !crate::roles::has_perm(perms, crate::roles::PERM_MASQUERADE) {
            return Err(ApiError::Forbidden("missing Masquerade permission"));
        }
    }
    let id = receipt.map(|r| r.op.clone()).unwrap_or_else(new_id);
    let created_at = now();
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
    let mentions_json = serde_json::to_string(&resolved_mentions.mentioned_user_ids)
        .unwrap_or_else(|_| "[]".to_string());
    let mut tx = crate::e2ee::message_write(
        s,
        me,
        &channel,
        enc_ver > 0,
        e2ee_epoch,
        sender_device_id.as_deref(),
        content,
    )
    .await?;
    if let Some(r) = receipt {
        r.record(&mut tx).await?;
    }
    sqlx::query(
        "INSERT INTO messages (id, channel_id, author_id, content, created_at, attachment_id, reply_to_id, encryption_version, e2ee_epoch, sender_device_id, mentions_json, mentions_everyone, masquerade_name, masquerade_avatar, masquerade_color)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&channel)
    .bind(me)
    .bind(content)
    .bind(created_at)
    .bind(attachment.as_ref().map(|a| a.id.as_str()))
    .bind(reply_to.as_ref().map(|r| r.id.as_str()))
    .bind(enc_ver)
    .bind(e2ee_epoch)
    .bind(&sender_device_id)
    .bind(&mentions_json)
    .bind(i64::from(resolved_mentions.mentions_everyone))
    .bind(masquerade.as_ref().and_then(|m| m.name.as_deref()))
    .bind(masquerade.as_ref().and_then(|m| m.avatar.as_deref()))
    .bind(masquerade.as_ref().and_then(|m| m.color.as_deref()))
    .execute(&mut *tx)
    .await?;
    crate::uploads::link_message_attachments(&mut tx, "channel", &id, &attachments).await?;
    tx.commit().await?;
    let (raw_author, author_avatar_updated_at, author_is_bot): (String, Option<i64>, i64) =
        sqlx::query_as("SELECT username, avatar_updated_at, is_bot FROM users WHERE id = ?")
            .bind(me)
            .fetch_one(&s.db)
            .await?;
    let author = masquerade
        .as_ref()
        .and_then(|m| m.name.clone())
        .unwrap_or(raw_author);
    let msg = MessageOut {
        id,
        channel_id: channel,
        author_id: me.to_string(),
        author,
        author_avatar_updated_at,
        author_is_bot: author_is_bot != 0,
        webhook_id: None,
        masquerade,
        content: content.to_string(),
        created_at,
        edited_at: None,
        pinned_at: None,
        thread_id: None,
        thread_count: 0,
        attachment,
        attachments,
        reply_to,
        reactions: Vec::new(),
        legacy_plaintext: false,
        encryption_version: enc_ver,
        e2ee_epoch,
        sender_device_id,
    };
    crate::unreads::mark_sent(s, &msg.author_id, "channel", &msg.channel_id, &msg.id).await;
    broadcast_new_message(s, &c.guild_id, &msg, &resolved_mentions).await;
    s.push
        .channel(&c.guild_id, &msg.channel_id, me, &msg.id, resolved_mentions);
    Ok(msg)
}

pub(crate) async fn broadcast_new_message(
    s: &AppState,
    guild: &str,
    msg: &MessageOut,
    mentions: &crate::parser::ResolvedGuildMentions,
) {
    let hidden: bool = sqlx::query_scalar("SELECT hide_members OR EXISTS(SELECT 1 FROM guild_members WHERE guild_id = ?1 AND hidden) FROM guilds WHERE id = ?1")
        .bind(guild)
        .fetch_optional(&s.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
    let mut event = json!(msg);
    event["guild_id"] = json!(guild);
    event["mentions_everyone"] = json!(mentions.mentions_everyone);
    if !hidden {
        event["mentioned_user_ids"] = json!(mentions.mentioned_user_ids);
        crate::roles::broadcast_channel_viewers(s, guild, &msg.channel_id, "message", &event).await;
        return;
    }
    let viewers = crate::roles::connected_channel_viewers(s, guild, &msg.channel_id).await;
    for (uid, can_manage) in viewers {
        let mut per_user = event.clone();
        if can_manage {
            per_user["mentioned_user_ids"] = json!(mentions.mentioned_user_ids);
        } else if mentions.mentioned_user_ids.iter().any(|m| m == &uid) {
            per_user["mentioned_user_ids"] = json!([uid]);
        } else {
            per_user["mentioned_user_ids"] = json!([]);
        }
        s.hub.send(&uid, "message", &per_user).await;
    }
}

#[derive(sqlx::FromRow)]
struct EditMsgRow {
    author_id: String,
    content: String,
    created_at: i64,
    attachment_id: Option<String>,
    reply_to_id: Option<String>,
    pinned_at: Option<i64>,
    thread_id: Option<String>,
    thread_count: i64,
    encryption_version: i64,
    e2ee_epoch: Option<i64>,
    sender_device_id: Option<String>,
    webhook_id: Option<String>,
    masquerade_name: Option<String>,
    masquerade_avatar: Option<String>,
    masquerade_color: Option<String>,
}

pub async fn edit_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((channel, msg_id)): Path<(String, String)>,
    Json(b): Json<NewMessage>,
) -> ApiResult<Json<MessageOut>> {
    edit_inner(s, me, channel, msg_id, b, None).await
}

pub(crate) async fn edit_inner(
    s: AppState,
    me: String,
    channel: String,
    msg_id: String,
    b: NewMessage,
    receipt: Option<&crate::hybrid::Commit>,
) -> ApiResult<Json<MessageOut>> {
    let c = channel_info(&s, &channel, &me).await?;
    crate::roles::require_channel_perm(
        &s,
        &c.guild_id,
        &channel,
        &me,
        crate::roles::PERM_SEND_MESSAGES,
        "missing Send Messages permission",
    )
    .await?;
    crate::roles::check_not_timed_out(&s, &c.guild_id, &me).await?;
    let is_enc = guild_is_encrypted(&s, &c.guild_id).await?;
    let content = b.content.trim();
    if is_enc {
        if b.encryption_version != 1 {
            return Err(ApiError::BadRequest(
                "encrypted server requires PQ-E2EE envelope",
            ));
        }
        if content.is_empty() || content.len() > 24_000 {
            return Err(ApiError::BadRequest("invalid encrypted message payload"));
        }
    } else {
        if content.is_empty() || content.len() > 4000 {
            return Err(ApiError::BadRequest("message must be 1-4000 characters"));
        }
        let parsed = crate::parser::parse_mentions(content);
        if parsed.mentions_everyone_or_here() {
            let perms = crate::roles::effective_channel_permissions(&s, &c.guild_id, &channel, &me)
                .await?
                .unwrap_or(0);
            if !crate::roles::has_perm(perms, crate::roles::PERM_MENTION_EVERYONE) {
                return Err(ApiError::Forbidden("missing Mention Everyone permission"));
            }
        }
        crate::server_pro::check_automod(&s, &c.guild_id, &me, content).await?;
    }
    let row: Option<EditMsgRow> = sqlx::query_as(
        "SELECT m.author_id, m.content, m.created_at, m.attachment_id, m.reply_to_id, m.pinned_at,
                t.id AS thread_id, COALESCE((SELECT COUNT(*) FROM thread_messages tm WHERE tm.thread_id = t.id), 0) AS thread_count,
                m.encryption_version, m.e2ee_epoch, m.sender_device_id,
                m.webhook_id, m.masquerade_name, m.masquerade_avatar, m.masquerade_color
         FROM messages m LEFT JOIN threads t ON t.parent_message_id = m.id
         WHERE m.id = ? AND m.channel_id = ?",
    )
    .bind(&msg_id)
    .bind(&channel)
    .fetch_optional(&s.db)
    .await?;
    let r = row.ok_or(ApiError::NotFound)?;
    if is_enc && r.encryption_version != 1 {
        return Err(ApiError::BadRequest("legacy messages are read-only"));
    }
    if r.author_id != me {
        return Err(ApiError::Forbidden("you can only edit your own messages"));
    }
    let edited_at = now();
    let next_epoch = if is_enc {
        b.e2ee_epoch.or(r.e2ee_epoch)
    } else {
        r.e2ee_epoch
    };
    let next_dev = if is_enc {
        b.sender_device_id.or(r.sender_device_id)
    } else {
        r.sender_device_id
    };
    let mut tx = crate::e2ee::message_write(
        &s,
        &me,
        &channel,
        is_enc,
        next_epoch,
        next_dev.as_deref(),
        content,
    )
    .await?;
    if let Some(r) = receipt {
        r.record(&mut tx).await?;
    }
    sqlx::query("UPDATE messages SET content = ?, edited_at = ?, e2ee_epoch = ?, sender_device_id = ? WHERE id = ?")
        .bind(content)
        .bind(edited_at)
        .bind(next_epoch)
        .bind(&next_dev)
        .bind(&msg_id)
        .execute(&mut *tx)
        .await?;
    if !is_enc && r.content != content {
        crate::p2_features::record_edit_version_tx(&mut tx, &msg_id, &r.content, edited_at).await?;
    }
    tx.commit().await?;
    let (raw_author, author_avatar_updated_at, author_is_bot): (String, Option<i64>, i64) =
        sqlx::query_as("SELECT username, avatar_updated_at, is_bot FROM users WHERE id = ?")
            .bind(&me)
            .fetch_one(&s.db)
            .await?;
    let masquerade = if r.masquerade_name.is_some()
        || r.masquerade_avatar.is_some()
        || r.masquerade_color.is_some()
    {
        Some(crate::webhooks::MasqueradeOut {
            name: r.masquerade_name.clone(),
            avatar: r.masquerade_avatar,
            color: r.masquerade_color,
        })
    } else {
        None
    };
    let author = r.masquerade_name.unwrap_or(raw_author);
    let mut att_map =
        crate::uploads::load_message_attachments_map(&s, "channel", std::slice::from_ref(&msg_id))
            .await?;
    let mut attachments = att_map.remove(&msg_id).unwrap_or_default();
    if attachments.is_empty()
        && let Some(aid) = r.attachment_id
        && let Some(att) = crate::uploads::load_attachment(&s, &aid).await?
    {
        attachments.push(att);
    }
    let attachment = attachments.first().cloned();
    let reply_to = match r.reply_to_id {
        Some(rid) => load_channel_reply(&s, &channel, &rid).await.ok(),
        None => None,
    };
    let mut rx_map =
        crate::rich::load_reactions(&s, false, std::slice::from_ref(&msg_id), &me).await?;
    let reactions = rx_map.remove(&msg_id).unwrap_or_default();
    let msg = MessageOut {
        id: msg_id,
        channel_id: channel,
        author_id: r.author_id,
        author,
        author_avatar_updated_at,
        author_is_bot: author_is_bot != 0,
        webhook_id: r.webhook_id,
        masquerade,
        content: content.to_string(),
        created_at: r.created_at,
        edited_at: Some(edited_at),
        pinned_at: r.pinned_at,
        thread_id: r.thread_id,
        thread_count: r.thread_count,
        attachment,
        attachments,
        reply_to,
        reactions,
        legacy_plaintext: false,
        encryption_version: r.encryption_version,
        e2ee_epoch: next_epoch,
        sender_device_id: next_dev,
    };
    crate::roles::broadcast_channel_viewers(
        &s,
        &c.guild_id,
        &msg.channel_id,
        "message.updated",
        &msg,
    )
    .await;
    Ok(Json(msg))
}

pub async fn delete_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((channel, msg_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    delete_inner(s, me, channel, msg_id, None).await
}

pub(crate) async fn delete_inner(
    s: AppState,
    me: String,
    channel: String,
    msg_id: String,
    receipt: Option<&crate::hybrid::Commit>,
) -> ApiResult<Json<Value>> {
    let c = channel_info(&s, &channel, &me).await?;
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT author_id, attachment_id FROM messages WHERE id = ? AND channel_id = ?",
    )
    .bind(&msg_id)
    .bind(&channel)
    .fetch_optional(&s.db)
    .await?;
    let (author_id, att_id) = row.ok_or(ApiError::NotFound)?;
    if author_id != me {
        crate::roles::require_channel_perm(
            &s,
            &c.guild_id,
            &channel,
            &me,
            crate::roles::PERM_MANAGE_MESSAGES,
            "you can only delete your own messages",
        )
        .await?;
    }
    let mut tx = s.db.begin().await?;
    if let Some(r) = receipt {
        r.record(&mut tx).await?;
    }
    sqlx::query("DELETE FROM messages WHERE id = ?")
        .bind(&msg_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    crate::uploads::cleanup_message_attachments(&s, "channel", &msg_id, att_id.as_deref()).await;
    if author_id != me {
        crate::roles::log_audit(
            &s,
            &c.guild_id,
            &me,
            "message.deleted",
            Some(&author_id),
            &format!("#{}", c.name),
        )
        .await;
    }
    crate::roles::broadcast_channel_viewers(
        &s,
        &c.guild_id,
        &channel,
        "message.deleted",
        &json!({ "id": msg_id, "channel_id": channel }),
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

// ---------- voice ----------

#[derive(Deserialize)]
pub struct VoicePreviewQuery {
    guild: Option<String>,
    invite: Option<String>,
}

pub async fn voice_preview(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel): Path<String>,
    Query(query): Query<VoicePreviewQuery>,
) -> ApiResult<Json<Value>> {
    use crate::roles;
    let c = channel_row_info(&s, &channel, &me).await?;
    let guild = match (query.guild, query.invite) {
        (Some(id), None) => id,
        (None, Some(code)) => resolve_invite(&s, &me, &code).await?.0.id,
        _ => return Err(ApiError::NotFound),
    };
    if c.kind != "voice" || c.guild_id != guild {
        return Err(ApiError::NotFound);
    }
    let perms = roles::require_channel_perm(
        &s,
        &guild,
        &channel,
        &me,
        roles::PERM_VIEW_CHANNEL | roles::PERM_VOICE_CONNECT,
        "voice access required",
    )
    .await?;
    let locked = c.password_hash.is_some()
        && !roles::has_perm(perms, roles::PERM_MANAGE_CHANNELS)
        && !s.hub.has_voice_pass(&me, &channel, now()).await;
    let members = if locked {
        None
    } else {
        Some(s.hub.voice_in_channel(&channel).await)
    };
    // Retain the names array for clients that predate the roster preview.
    let participants = members
        .as_ref()
        .map(|rows| rows.iter().map(|p| &p.username).collect::<Vec<_>>());
    Ok(Json(json!({
        "guild": guild, "name": c.name, "user_limit": c.user_limit,
        "participants": participants, "members": members
    })))
}

pub async fn voice_policy(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel): Path<String>,
) -> ApiResult<Json<Value>> {
    use crate::roles;
    let c = channel_row_info(&s, &channel, &me).await?;
    if c.kind != "voice" {
        return Err(ApiError::BadRequest("not a voice channel"));
    }
    roles::require_channel_perm(
        &s,
        &c.guild_id,
        &channel,
        &me,
        roles::PERM_VIEW_CHANNEL | roles::PERM_VOICE_CONNECT,
        "voice access required",
    )
    .await?;
    let registry = &s.config.media;
    let _guard = registry.changes.read().await;
    let mut tx = s.db.begin().await?;
    let allowed: Vec<String> = sqlx::query_scalar(
        "SELECT backend_id FROM voice_channel_backends WHERE channel_id=? ORDER BY backend_id",
    )
    .bind(&channel)
    .fetch_all(&mut *tx)
    .await?;
    let pinned: Option<String> =
        sqlx::query_scalar("SELECT backend_id FROM voice_room_backends WHERE channel_id=?")
            .bind(&channel)
            .fetch_optional(&mut *tx)
            .await?;
    let allow_default = !crate::media::regional_only(&mut tx, &channel).await?;
    let mut options = vec![];
    if allow_default {
        options.push(registry.default.choice(&mut tx, false).await?);
    }
    let candidates = registry.candidates(&channel);
    let allowed: Vec<_> = allowed
        .into_iter()
        .filter(|id| candidates.contains(id))
        .collect();
    for id in &allowed {
        options.push(registry.backend(id)?.choice(&mut tx, false).await?);
    }
    let current = match pinned {
        Some(id) => Some(registry.backend(&id)?.choice(&mut tx, true).await?),
        None => None,
    };
    Ok(Json(
        json!({"options":options,"current":current,"allowed":allowed,"admin":false,"allow_default":allow_default}),
    ))
}

#[derive(Deserialize, Default)]
pub struct VoiceTokenBody {
    #[serde(default)]
    media_registry: u8,
    backend_id: Option<String>,
    password: Option<String>,
    device_id: Option<String>,
}

pub async fn voice_token(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel): Path<String>,
    body: String,
) -> ApiResult<Json<Value>> {
    let parsed_body = match body.trim() {
        "" | "null" => VoiceTokenBody::default(),
        _ => serde_json::from_str(&body)
            .map_err(|_| ApiError::BadRequest("invalid voice request"))?,
    };
    let c = channel_row_info(&s, &channel, &me).await?;
    if c.kind != "voice" {
        return Err(ApiError::BadRequest("not a voice channel"));
    }
    s.action_limiter.check(
        "voice-token",
        &me,
        std::time::Duration::from_secs(60),
        30,
        "too many voice token requests",
    )?;
    let perms = crate::roles::require_channel_perm(
        &s,
        &c.guild_id,
        &channel,
        &me,
        crate::roles::PERM_VOICE_CONNECT | crate::roles::PERM_VIEW_CHANNEL,
        "missing Connect to Voice permission",
    )
    .await?;

    if guild_is_encrypted(&s, &c.guild_id).await? {
        let admitted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM e2ee_admission_requests a
            JOIN user_devices d ON d.id = a.device_id AND d.user_id = a.user_id
            WHERE a.guild_id = ? AND a.device_id = ? AND d.user_id = ? AND d.revoked_at IS NULL AND a.status = 'admitted')")
            .bind(&c.guild_id).bind(&parsed_body.device_id).bind(&me).fetch_one(&s.db).await?;
        if !admitted || !crate::roles::has_perm(perms, crate::roles::PERM_VIEW_CHANNEL) {
            return Err(ApiError::Forbidden(
                "device admission and channel access required for encrypted voice",
            ));
        }
    }

    // Check voice channel password (Administrators bypass).
    if let Some(ref pw_hash) = c.password_hash
        && !crate::roles::has_perm(perms, crate::roles::PERM_ADMINISTRATOR)
    {
        s.auth_limiter.check(&format!("vpass:{me}:{}", c.id))?;
        let provided = parsed_body.password.unwrap_or_default();
        if provided.is_empty()
            || provided.len() > 128
            || !verify_password(provided, pw_hash.clone()).await
        {
            return Err(ApiError::Forbidden("incorrect channel password"));
        }
    }

    // Check voice user limit (Move Members permission bypasses).
    if c.user_limit > 0 && !crate::roles::has_perm(perms, crate::roles::PERM_VOICE_MOVE_MEMBERS) {
        let inside = s.hub.voice_in_channel(&c.id).await;
        let already_in = inside.iter().any(|v| v.user_id == me);
        if !already_in && (inside.len() as i64) >= c.user_limit {
            return Err(ApiError::Forbidden("voice channel is full"));
        }
    }

    let (server_muted, server_deafened, timed_out_until): (i64, i64, Option<i64>) = sqlx::query_as(
        "SELECT server_muted, server_deafened, timed_out_until FROM guild_members WHERE guild_id = ? AND user_id = ?",
    )
    .bind(&c.guild_id)
    .bind(&me)
    .fetch_one(&s.db)
    .await?;
    let timed_out = timed_out_until.is_some_and(|u| u > now());
    let can_speak = crate::roles::has_perm(perms, crate::roles::PERM_VOICE_SPEAK) && !timed_out;
    let priority = crate::roles::has_perm(perms, crate::roles::PERM_PRIORITY_SPEAKER);

    let (username,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
        .bind(&me)
        .fetch_one(&s.db)
        .await?;
    let (backend, room) = s
        .config
        .media
        .assign(
            &s.db,
            &c.id,
            parsed_body.media_registry == 1,
            parsed_body.backend_id.as_deref(),
        )
        .await?;
    let token = AccessToken::with_api_key(&backend.key, &backend.secret)
        .with_identity(&me)
        .with_name(&username)
        .with_grants(VideoGrants {
            room_join: true,
            room: room.clone(),
            can_publish: Some(can_speak),
            // LiveKit source grants override can_publish. Never give one to a listener.
            can_publish_sources: if !can_speak {
                vec![]
            } else {
                crate::screen::sources()
            },
            can_subscribe: Some(true),
            can_publish_data: Some(true),
            ..Default::default()
        })
        .with_ttl(std::time::Duration::from_secs(crate::media::TOKEN_TTL))
        .to_jwt()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    s.hub
        .record_voice_pass(&me, &c.id, now() + crate::media::TOKEN_TTL as i64)
        .await;
    Ok(Json(json!({
        "screen_transport": "livekit",
        "url": backend.public_url,
        "backend_id": backend.id,
        "audio_only": false,
        "region": backend.region,
        "token": token,
        "room": room,
        "can_speak": can_speak,
        "priority": priority,
        "server_muted": server_muted != 0,
        "server_deafened": server_deafened != 0,
        "bitrate": c.bitrate,
    })))
}

// ---------- friends ----------

#[derive(Serialize, sqlx::FromRow)]
struct FriendRow {
    id: String,
    username: String,
    close: i64,
    close_back: i64,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    bio: Option<String>,
    banner_updated_at: Option<i64>,
    presence_status: String,
}

#[derive(Serialize)]
struct FriendOut {
    id: String,
    username: String,
    /// I marked them as Close Friend
    close: bool,
    /// They marked me as Close Friend (remote desktop needs both)
    close_back: bool,
    online: bool,
    presence_status: String,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    bio: Option<String>,
    banner_updated_at: Option<i64>,
    activity: Option<crate::hub::GameActivity>,
    voice: Option<Value>,
}

async fn visible_room(
    s: &AppState,
    viewer: &str,
    v: &crate::hub::VoiceState,
) -> ApiResult<Option<(String, String)>> {
    if !crate::roles::effective_channel_permissions(s, &v.guild_id, &v.channel_id, viewer)
        .await?
        .is_some_and(|p| crate::roles::has_perm(p, crate::roles::PERM_VIEW_CHANNEL))
    {
        return Ok(None);
    }
    let names: Option<(String, String)> = sqlx::query_as(
        "SELECT g.name, c.name FROM channels c JOIN guilds g ON g.id = c.guild_id
         WHERE c.id = ? AND g.id = ? AND c.kind = 'voice'",
    )
    .bind(&v.channel_id)
    .bind(&v.guild_id)
    .fetch_optional(&s.db)
    .await?;
    Ok(names)
}

/// Link cards expose only the account name and global avatar, never private presence or activity.
pub async fn profile_summary(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    if crate::dm::is_blocked_either(&s, &me, &id).await? {
        return Err(ApiError::NotFound);
    }
    let (username, avatar): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(&id)
            .fetch_optional(&s.db)
            .await?
            .ok_or(ApiError::NotFound)?;
    Ok(Json(
        json!({"id": id, "username": username, "avatar_updated_at": avatar}),
    ))
}

pub async fn list_friends(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Value>> {
    let mine: Vec<FriendRow> = sqlx::query_as(
        "SELECT u.id, u.username, f.close, COALESCE(b.close, 0) AS close_back,
                u.status_text, u.avatar_updated_at, u.bio, u.banner_updated_at, u.presence_status
         FROM friendships f
         JOIN users u ON u.id = f.friend_id
         LEFT JOIN friendships b ON b.owner_id = f.friend_id AND b.friend_id = f.owner_id AND b.status = 'accepted'
         WHERE f.owner_id = ? AND f.status = 'accepted'
         ORDER BY u.username",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    let mut friends = Vec::with_capacity(mine.len());
    // Several friends can be in one room. Resolve its visibility once per request.
    let mut rooms = std::collections::HashMap::new();
    for f in mine {
        let pub_status = s.hub.public_presence(&f.id, Some(&f.presence_status)).await;
        let online = pub_status != "offline";
        let mut voice = None;
        if online && let Some(v) = s.hub.voice_get(&f.id).await {
            let room = match rooms.entry(v.channel_id.clone()) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(visible_room(&s, &me, &v).await?)
                }
            };
            voice = room.as_ref().map(|(guild, channel)| {
                json!({
                    "guild_id": v.guild_id, "guild_name": guild, "channel_id": v.channel_id,
                    "channel_name": channel, "sharing": v.sharing,
                })
            });
        }
        friends.push(FriendOut {
            voice,
            activity: if online {
                s.hub.get_activity(&f.id).await
            } else {
                None
            },
            online,
            presence_status: pub_status,
            close: f.close != 0,
            close_back: f.close_back != 0,
            id: f.id,
            username: f.username,
            status_text: f.status_text,
            avatar_updated_at: f.avatar_updated_at,
            bio: f.bio,
            banner_updated_at: f.banner_updated_at,
        });
    }
    let incoming: Vec<(String, String)> = sqlx::query_as(
        "SELECT u.id, u.username FROM friendships f JOIN users u ON u.id = f.owner_id
         WHERE f.friend_id = ? AND f.status = 'pending'",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    let outgoing: Vec<(String, String)> = sqlx::query_as(
        "SELECT u.id, u.username FROM friendships f JOIN users u ON u.id = f.friend_id
         WHERE f.owner_id = ? AND f.status = 'pending'",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    let blocked: Vec<(String, String)> = sqlx::query_as(
        "SELECT u.id, u.username FROM blocks b JOIN users u ON u.id = b.blocked_id
         WHERE b.blocker_id = ? ORDER BY u.username",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    let pair = |v: Vec<(String, String)>| -> Vec<Value> {
        v.into_iter()
            .map(|(id, username)| json!({ "id": id, "username": username }))
            .collect()
    };
    Ok(Json(json!({
        "friends": friends,
        "incoming": pair(incoming),
        "outgoing": pair(outgoing),
        "blocked": pair(blocked),
    })))
}

#[derive(Deserialize)]
pub struct FriendRequestBody {
    username: String,
}

pub async fn friend_request(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<FriendRequestBody>,
) -> ApiResult<Json<Value>> {
    let (target,): (String,) = sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(b.username.trim())
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::NotFound)?;
    if target == me {
        return Err(ApiError::BadRequest("cannot add yourself"));
    }
    if crate::dm::is_blocked_either(&s, &me, &target).await? {
        return Err(ApiError::Forbidden(
            "cannot send friend request to this user",
        ));
    }
    // If they already asked me, this is an implicit accept.
    let theirs: Option<(String,)> =
        sqlx::query_as("SELECT status FROM friendships WHERE owner_id = ? AND friend_id = ?")
            .bind(&target)
            .bind(&me)
            .fetch_optional(&s.db)
            .await?;
    if theirs.as_ref().is_some_and(|(st,)| st == "pending") {
        accept(&s, &me, &target).await?;
        return Ok(Json(json!({ "status": "accepted" })));
    }
    let res = sqlx::query(
        "INSERT OR IGNORE INTO friendships (owner_id, friend_id, status, close, created_at) VALUES (?, ?, 'pending', 0, ?)",
    )
    .bind(&me)
    .bind(&target)
    .bind(now())
    .execute(&s.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::Conflict("already friends or request pending"));
    }
    s.hub
        .send(&target, "friend.request", json!({ "from_id": me }))
        .await;
    Ok(Json(json!({ "status": "pending" })))
}

async fn accept(s: &AppState, me: &str, requester: &str) -> ApiResult<()> {
    let mut tx = s.db.begin().await?;
    let r = sqlx::query(
        "UPDATE friendships SET status = 'accepted' WHERE owner_id = ? AND friend_id = ? AND status = 'pending'",
    )
    .bind(requester)
    .bind(me)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    sqlx::query(
        "INSERT INTO friendships (owner_id, friend_id, status, close, created_at) VALUES (?, ?, 'accepted', 0, ?)
         ON CONFLICT(owner_id, friend_id) DO UPDATE SET status = 'accepted'",
    )
    .bind(me)
    .bind(requester)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    s.hub
        .send(requester, "friend.accepted", json!({ "by": me }))
        .await;
    Ok(())
}

pub async fn friend_accept(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(requester): Path<String>,
) -> ApiResult<Json<Value>> {
    accept(&s, &me, &requester).await?;
    Ok(Json(json!({ "status": "accepted" })))
}

#[derive(Deserialize)]
pub struct CloseBody {
    close: bool,
}

pub async fn friend_close(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(friend): Path<String>,
    Json(b): Json<CloseBody>,
) -> ApiResult<Json<Value>> {
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let (own, other): (bool, bool) = sqlx::query_as(
        "SELECT a.close, b.close FROM friendships a JOIN friendships b
         ON b.owner_id=a.friend_id AND b.friend_id=a.owner_id
         WHERE a.owner_id=? AND a.friend_id=? AND a.status='accepted' AND b.status='accepted'",
    )
    .bind(&me)
    .bind(&friend)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    if b.close && !own {
        sqlx::query("UPDATE friendships SET close=1 WHERE owner_id=? AND friend_id=?")
            .bind(&me)
            .bind(&friend)
            .execute(&mut *tx)
            .await?;
    } else if !b.close {
        sqlx::query("UPDATE friendships SET close=0 WHERE (owner_id=?1 AND friend_id=?2) OR (owner_id=?2 AND friend_id=?1)")
            .bind(&me).bind(&friend).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    if b.close && !own {
        let event = if other {
            "friend.close_accepted"
        } else {
            "friend.close_request"
        };
        s.hub.send(&friend, event, json!({"by":me})).await;
    }
    s.hub
        .send(
            &friend,
            "friend.updated",
            json!({ "by": me, "close": b.close }),
        )
        .await;
    // Revoking Close Friend ends any open remote session between the pair (and evicts LiveKit).
    if !b.close {
        crate::remote::end_sessions_between(&s, &me, &friend).await?;
    }
    Ok(Json(
        json!({ "close": b.close, "mutual": b.close && other }),
    ))
}

/// Decline an incoming request, cancel an outgoing request, or unfriend an existing friend.
pub async fn friend_remove(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(other): Path<String>,
) -> ApiResult<Json<Value>> {
    let r = sqlx::query(
        "DELETE FROM friendships WHERE (owner_id = ?1 AND friend_id = ?2) OR (owner_id = ?2 AND friend_id = ?1)",
    )
    .bind(&me)
    .bind(&other)
    .execute(&s.db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    crate::remote::end_sessions_between(&s, &me, &other).await?;
    crate::calls::end_calls_between(&s, &me, &other).await?;
    for uid in [&me, &other] {
        s.hub.send(uid, "friend.updated", json!({ "by": me })).await;
    }
    Ok(Json(json!({ "removed": true })))
}

// ---------- websocket ----------

#[derive(Deserialize)]
pub struct WsQuery {
    token: Option<String>,
    format: Option<String>,
    ready: Option<String>,
    session_id: Option<String>,
    seq: Option<u64>,
}

pub async fn ws(
    State(s): State<AppState>,
    Query(q): Query<WsQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let preauth = match q.token {
        Some(t) => Some(
            crate::auth::resolve_auth_credential_with_session(&s.db, &s.config.jwt_secret, &t)
                .await
                .ok_or(ApiError::Unauthorized)?,
        ),
        None => None,
    };
    let wire_fmt = match q.format.as_deref().map(str::trim) {
        Some(f) if f.eq_ignore_ascii_case("msgpack") => crate::hub::WireFormat::MsgPack,
        _ => crate::hub::WireFormat::Json,
    };
    let ready_flags = q.ready.unwrap_or_default();
    let resume = q.session_id.zip(q.seq);
    Ok(upgrade
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| handle_socket(s, preauth, wire_fmt, ready_flags, resume, socket)))
}

static SOCKET_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[derive(Deserialize)]
struct ClientMsg {
    t: String,
    #[serde(default)]
    d: Value,
}

pub(crate) async fn broadcast_voice_state(
    s: &AppState,
    guild_id: &str,
    v: &crate::hub::VoiceState,
    joined: bool,
) {
    let payload = json!({
        "user_id": v.user_id,
        "username": v.username,
        "guild_id": v.guild_id,
        "channel_id": v.channel_id,
        "camera_on": v.camera_on,
        "sharing": v.sharing,
        "self_muted": v.self_muted,
        "self_deafened": v.self_deafened,
        "server_muted": v.server_muted,
        "server_deafened": v.server_deafened,
        "priority": v.priority,
        "joined": joined
    });
    crate::roles::broadcast_channel_viewers(s, guild_id, &v.channel_id, "voice.state", &payload)
        .await;
    // Always notify the participant themselves even if their permission was just revoked.
    if !joined {
        s.hub.send(&v.user_id, "voice.state", &payload).await;
        tokio::spawn(crate::music::on_voice_member_left(
            s.clone(),
            guild_id.to_string(),
            v.channel_id.clone(),
            v.user_id.clone(),
        ));
    } else {
        tokio::spawn(crate::music::on_voice_member_joined(
            s.clone(),
            guild_id.to_string(),
            v.channel_id.clone(),
            v.user_id.clone(),
        ));
    }
}

async fn broadcast_voice(s: &AppState, guild_id: &str, v: &crate::hub::VoiceState, joined: bool) {
    broadcast_voice_state(s, guild_id, v, joined).await;
}

pub(crate) async fn broadcast_presence_status(s: &AppState, user_id: &str) {
    let pub_status = s.hub.public_presence(user_id, None).await;
    let online = pub_status != "offline";
    let peers: Vec<(String,)> = sqlx::query_as(
        "SELECT friend_id AS uid FROM friendships WHERE owner_id = ?1 AND status = 'accepted'
         UNION
         SELECT m2.user_id AS uid FROM guild_members m1
         JOIN guilds g ON g.id = m1.guild_id
         JOIN guild_members m2 ON m2.guild_id = m1.guild_id
         WHERE m1.user_id = ?1 AND m2.user_id != ?1 AND g.hide_members = 0 AND NOT m1.hidden",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();
    let mut targets: std::collections::HashSet<String> = peers.into_iter().map(|(u,)| u).collect();
    let hidden_guilds: Vec<(String,)> = sqlx::query_as(
        "SELECT gm.guild_id FROM guild_members gm
         JOIN guilds g ON g.id = gm.guild_id
         WHERE gm.user_id = ? AND (g.hide_members = 1 OR gm.hidden)",
    )
    .bind(user_id)
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();
    for (gid,) in hidden_guilds {
        if let Ok(cache) = crate::roles::GuildPermCache::load(s, &gid, None).await {
            for uid in cache.member_ids() {
                if uid != user_id
                    && s.hub.is_connected(uid).await
                    && cache.guild_perms(uid).is_some_and(|p| {
                        crate::roles::has_perm(p, crate::roles::PERM_MANAGE_SERVER)
                    })
                {
                    targets.insert(uid.to_string());
                }
            }
        }
    }
    let payload = json!({ "user_id": user_id, "online": online, "presence_status": pub_status });
    for uid in targets {
        s.hub.send(&uid, "presence.update", &payload).await;
    }
    // Echo the user's true preference back to their own connected clients.
    let self_status = if s.hub.is_connected(user_id).await {
        s.hub.get_presence_pref(user_id).await
    } else {
        "offline".to_string()
    };
    s.hub
        .send(
            user_id,
            "presence.update",
            json!({ "user_id": user_id, "online": self_status != "offline", "presence_status": self_status }),
        )
        .await;
}

pub(crate) async fn handle_client_msg(s: &AppState, user: &str, socket_id: u64, text: &str) {
    let Ok(msg) = serde_json::from_str::<ClientMsg>(text) else {
        return;
    };
    handle_client_parsed_msg(s, user, socket_id, msg).await;
}

async fn handle_client_msgpack(s: &AppState, user: &str, socket_id: u64, bytes: &[u8]) {
    let Ok(msg) = rmp_serde::from_slice::<ClientMsg>(bytes) else {
        return;
    };
    handle_client_parsed_msg(s, user, socket_id, msg).await;
}

async fn handle_client_parsed_msg(s: &AppState, user: &str, socket_id: u64, msg: ClientMsg) {
    match msg.t.as_str() {
        "voice.join" => {
            let Some(channel) = msg.d.get("channel_id").and_then(Value::as_str) else {
                return;
            };
            let Ok(c) = channel_info(s, channel, user).await else {
                return;
            };
            if c.kind != "voice" {
                return;
            }
            let Ok(perms) = crate::roles::require_channel_perm(
                s,
                &c.guild_id,
                &c.id,
                user,
                crate::roles::PERM_VIEW_CHANNEL | crate::roles::PERM_VOICE_CONNECT,
                "missing Connect permission",
            )
            .await
            else {
                return;
            };
            if c.has_password
                && !crate::roles::has_perm(perms, crate::roles::PERM_ADMINISTRATOR)
                && !s.hub.has_voice_pass(user, &c.id, now()).await
            {
                return;
            }
            if c.user_limit > 0
                && !crate::roles::has_perm(perms, crate::roles::PERM_VOICE_MOVE_MEMBERS)
            {
                let inside = s.hub.voice_in_channel(&c.id).await;
                if !inside.iter().any(|v| v.user_id == user)
                    && (inside.len() as i64) >= c.user_limit
                {
                    return;
                }
            }
            if guild_is_encrypted(s, &c.guild_id).await.unwrap_or(false) {
                let admitted: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM e2ee_admission_requests a
                     JOIN user_devices d ON d.id = a.device_id AND d.user_id = a.user_id
                     WHERE a.guild_id = ? AND a.user_id = ? AND d.revoked_at IS NULL AND a.status = 'admitted')",
                )
                .bind(&c.guild_id)
                .bind(user)
                .fetch_one(&s.db)
                .await
                .unwrap_or(false);
                if !admitted {
                    return;
                }
            }
            let Ok((username,)) =
                sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
                    .bind(user)
                    .fetch_one(&s.db)
                    .await
            else {
                return;
            };
            let (server_muted, server_deafened): (i64, i64) = sqlx::query_as(
                "SELECT server_muted, server_deafened FROM guild_members WHERE guild_id = ? AND user_id = ?",
            )
            .bind(&c.guild_id)
            .bind(user)
            .fetch_one(&s.db)
            .await
            .unwrap_or((0, 0));
            let self_muted = msg
                .d
                .get("self_muted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let self_deafened = msg
                .d
                .get("self_deafened")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(old) = s.hub.voice_leave(user, None).await {
                broadcast_voice(s, &old.guild_id.clone(), &old, false).await;
            }
            let v = crate::hub::VoiceState {
                user_id: user.to_string(),
                username,
                guild_id: c.guild_id.clone(),
                channel_id: c.id,
                camera_on: msg
                    .d
                    .get("camera_on")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                sharing: msg
                    .d
                    .get("sharing")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                self_muted,
                self_deafened,
                server_muted: server_muted != 0,
                server_deafened: server_deafened != 0,
                priority: crate::roles::has_perm(perms, crate::roles::PERM_PRIORITY_SPEAKER),
                socket: socket_id,
            };
            s.hub.voice_join(v.clone()).await;
            broadcast_voice(s, &c.guild_id, &v, true).await;
        }
        "voice.self_state" => {
            let self_muted = msg.d.get("self_muted").and_then(Value::as_bool);
            let self_deafened = msg.d.get("self_deafened").and_then(Value::as_bool);
            if let Some(updated) = s
                .hub
                .voice_update(user, |v| {
                    if v.socket != socket_id {
                        return;
                    }
                    if let Some(camera) = msg.d.get("camera_on").and_then(Value::as_bool) {
                        v.camera_on = camera;
                    }
                    if let Some(sharing) = msg.d.get("sharing").and_then(Value::as_bool) {
                        v.sharing = sharing;
                    }
                    if let Some(m) = self_muted {
                        v.self_muted = m;
                    }
                    if let Some(d) = self_deafened {
                        v.self_deafened = d;
                    }
                })
                .await
            {
                if msg.d.get("sharing").and_then(Value::as_bool) == Some(false) {
                    let snap = s
                        .hub
                        .set_stream_thumbnail(&updated.channel_id, user, None)
                        .await;
                    broadcast_voice_status(s, &updated.guild_id, &snap).await;
                }
                broadcast_voice(s, &updated.guild_id.clone(), &updated, true).await;
            }
        }
        "voice.leave" => {
            if let Some(old) = s.hub.voice_leave(user, Some(socket_id)).await {
                let snap = s.hub.get_voice_channel_status(&old.channel_id).await;
                broadcast_voice_status(s, &old.guild_id, &snap).await;
                broadcast_voice(s, &old.guild_id.clone(), &old, false).await;
            }
        }
        "typing.channel" => {
            let Some(channel) = msg.d.get("channel_id").and_then(Value::as_str) else {
                return;
            };
            let Ok(c) = channel_info(s, channel, user).await else {
                return;
            };
            if c.kind != "text" && c.kind != "voice" {
                return;
            }
            if crate::roles::require_channel_perm(
                s,
                &c.guild_id,
                channel,
                user,
                crate::roles::PERM_VIEW_CHANNEL | crate::roles::PERM_SEND_MESSAGES,
                "missing permission",
            )
            .await
            .is_err()
            {
                return;
            }
            let Ok((username,)) =
                sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
                    .bind(user)
                    .fetch_one(&s.db)
                    .await
            else {
                return;
            };
            let payload = json!({ "scope": "channel", "channel_id": channel, "user_id": user, "username": username });
            for (uid, _) in crate::roles::connected_channel_viewers(s, &c.guild_id, channel).await {
                if uid != user {
                    s.hub.send(&uid, "typing", &payload).await;
                }
            }
        }
        "typing.dm" => {
            let Some(peer) = msg.d.get("peer_id").and_then(Value::as_str) else {
                return;
            };
            if crate::dm::is_blocked_either(s, user, peer)
                .await
                .unwrap_or(true)
            {
                return;
            }
            if !crate::dm::are_friends(s, user, peer).await.unwrap_or(false) {
                return;
            }
            let Ok((username,)) =
                sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
                    .bind(user)
                    .fetch_one(&s.db)
                    .await
            else {
                return;
            };
            s.hub
                .send(peer, "typing", json!({ "scope": "dm", "peer_id": user, "user_id": user, "username": username }))
                .await;
        }
        "typing.group" => {
            let Some(group_id) = msg.d.get("group_id").and_then(Value::as_str) else {
                return;
            };
            if !crate::groups::is_group_member(s, group_id, user)
                .await
                .unwrap_or(false)
            {
                return;
            }
            let Ok((username,)) =
                sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
                    .bind(user)
                    .fetch_one(&s.db)
                    .await
            else {
                return;
            };
            let payload = json!({ "scope": "group", "group_id": group_id, "user_id": user, "username": username });
            for uid in crate::groups::group_member_ids(s, group_id)
                .await
                .unwrap_or_default()
            {
                if uid != user && s.hub.is_connected(&uid).await {
                    s.hub.send(&uid, "typing", &payload).await;
                }
            }
        }
        "activity.update" => {
            let game_id = msg
                .d
                .get("game_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|g| !g.is_empty());
            match game_id {
                Some(gid) => {
                    if let Ok(Some(name)) = crate::games::lookup_game_name(s, gid).await {
                        let act = s
                            .hub
                            .set_activity(
                                user,
                                crate::hub::GameActivity {
                                    game_id: gid.to_string(),
                                    detail: crate::games::activity_detail(
                                        gid,
                                        msg.d.get("detail").and_then(Value::as_str),
                                    ),
                                    name,
                                    started_at: now(),
                                    socket: socket_id,
                                },
                            )
                            .await;
                        crate::games::broadcast_activity(s, user, Some(&act)).await;
                    }
                }
                None => {
                    if s.hub.clear_activity(user, None).await {
                        crate::games::broadcast_activity(s, user, None).await;
                    }
                }
            }
        }
        _ => {}
    }
}

async fn authenticate_socket(
    s: &AppState,
    socket: &mut WebSocket,
) -> Option<(String, Option<String>)> {
    let frame = tokio::time::timeout(Duration::from_secs(5), socket.recv())
        .await
        .ok()??;
    let msg: ClientMsg = match frame {
        Ok(Message::Text(text)) => serde_json::from_str(text.as_str()).ok()?,
        Ok(Message::Binary(bin)) => rmp_serde::from_slice(&bin).ok()?,
        _ => return None,
    };
    if msg.t != "auth" {
        return None;
    }
    let token = msg.d.get("token").and_then(Value::as_str)?;
    crate::auth::resolve_auth_credential_with_session(&s.db, &s.config.jwt_secret, token).await
}

async fn build_ready_payload(
    s: &AppState,
    user: &str,
    wire_fmt: crate::hub::WireFormat,
    ready_flags: &str,
) -> Value {
    let flags: std::collections::HashSet<String> = ready_flags
        .split(',')
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty())
        .collect();
    let want_all = flags.contains("all");
    let mut d = json!({
        "user_id": user,
        "format": match wire_fmt {
            crate::hub::WireFormat::Json => "json",
            crate::hub::WireFormat::MsgPack => "msgpack",
        }
    });
    if (want_all || flags.contains("guilds"))
        && let Ok(guilds) = load_user_guilds(s, user).await
        && let Some(obj) = d.as_object_mut()
    {
        obj.insert("guilds".to_string(), json!(guilds));
    }
    if (want_all || flags.contains("unreads"))
        && let Ok(unreads) = crate::unreads::compute_unreads_snapshot(s, user).await
        && let Some(obj) = d.as_object_mut()
    {
        obj.insert("unreads".to_string(), json!(unreads));
    }
    json!({ "t": "ready", "d": d })
}

/// Filters replayed WebSocket events against the user's current guild/channel/thread/group permissions.
/// Fails closed if a channel, thread, or group no longer exists or access was revoked.
pub(crate) async fn filter_resumed_events(
    s: &AppState,
    user: &str,
    events: Vec<crate::hub::BufferedEvent>,
) -> Vec<crate::hub::BufferedEvent> {
    let mut allowed = Vec::with_capacity(events.len());
    for ev in events {
        if let Some(ref tid) = ev.thread_id
            && crate::threads_bots_rpc::check_thread_access(s, tid, user, false)
                .await
                .is_err()
        {
            continue;
        }
        if let Some(ref group_id) = ev.group_id
            && !crate::groups::is_group_member(s, group_id, user)
                .await
                .unwrap_or(false)
        {
            continue;
        }
        if let Some(ref cid) = ev.channel_id {
            let gid: Option<String> =
                sqlx::query_scalar::<_, String>("SELECT guild_id FROM channels WHERE id = ?")
                    .bind(cid)
                    .fetch_optional(&s.db)
                    .await
                    .ok()
                    .flatten();
            // Fail closed if the channel was deleted while disconnected.
            let Some(gid) = gid else {
                continue;
            };
            let perms = crate::roles::effective_channel_permissions(s, &gid, cid, user)
                .await
                .ok()
                .flatten()
                .unwrap_or(0);
            if !crate::roles::has_perm(perms, crate::roles::PERM_VIEW_CHANNEL) {
                continue;
            }
        } else if let Some(ref gid) = ev.guild_id
            && !is_member(s, gid, user).await.unwrap_or(false)
        {
            continue;
        }
        allowed.push(ev);
    }
    allowed
}

async fn handle_socket(
    s: AppState,
    preauth: Option<(String, Option<String>)>,
    wire_fmt: crate::hub::WireFormat,
    ready_flags: String,
    resume: Option<(String, u64)>,
    mut socket: WebSocket,
) {
    let (user, auth_session_id) = match preauth {
        Some(pair) => pair,
        None => match authenticate_socket(&s, &mut socket).await {
            Some(pair) => pair,
            None => {
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 4001,
                        reason: "unauthorized".into(),
                    })))
                    .await;
                return;
            }
        },
    };
    let socket_id = SOCKET_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(Some((pref,))) =
        sqlx::query_as::<_, (String,)>("SELECT presence_status FROM users WHERE id = ?")
            .bind(&user)
            .fetch_optional(&s.db)
            .await
    {
        s.hub.set_presence_pref(&user, &pref).await;
    }

    enum BoundRx {
        Json(tokio::sync::mpsc::Receiver<String>),
        MsgPack(tokio::sync::mpsc::Receiver<Vec<u8>>),
    }
    impl BoundRx {
        async fn recv_frame(&mut self) -> Option<Message> {
            match self {
                Self::Json(rx) => rx.recv().await.map(|t| Message::Text(t.into())),
                Self::MsgPack(rx) => rx.recv().await.map(|b| Message::Binary(b.into())),
            }
        }

        fn frame_seq(msg: &Message) -> Option<u64> {
            match msg {
                Message::Text(t) => serde_json::from_str::<Value>(t.as_str())
                    .ok()
                    .and_then(|v| v.get("seq")?.as_u64()),
                Message::Binary(b) => rmp_serde::from_slice::<Value>(b)
                    .ok()
                    .and_then(|v| v.get("seq")?.as_u64()),
                _ => None,
            }
        }
    }

    let (mut rx, went_online) = match wire_fmt {
        crate::hub::WireFormat::Json => {
            let (r, w) = s
                .hub
                .register_with_session(&user, auth_session_id.clone())
                .await;
            (BoundRx::Json(r), w)
        }
        crate::hub::WireFormat::MsgPack => {
            let (r, w) = s
                .hub
                .register_msgpack_with_session(&user, auth_session_id.clone())
                .await;
            (BoundRx::MsgPack(r), w)
        }
    };

    let mut replayed_watermark: u64 = 0;
    let resumed = if let Some((ref sid, last_seq)) = resume {
        if let Some((missed, latest_seq)) = s.hub.resume_events(&user, sid, last_seq).await {
            replayed_watermark = latest_seq;
            let permitted = filter_resumed_events(&s, &user, missed).await;
            let replayed_count = permitted.len();
            let mut failed = false;
            for ev in permitted {
                let frame = match wire_fmt {
                    crate::hub::WireFormat::Json => Message::Text(ev.json.into()),
                    crate::hub::WireFormat::MsgPack => serde_json::from_str::<Value>(&ev.json)
                        .ok()
                        .and_then(|v| rmp_serde::to_vec_named(&v).ok())
                        .map(|b| Message::Binary(b.into()))
                        .unwrap_or_else(|| Message::Text(ev.json.into())),
                };
                if socket.send(frame).await.is_err() {
                    failed = true;
                    break;
                }
            }
            if failed {
                drop(rx);
                s.hub.prune(&user).await;
                return;
            }
            let ack_val = json!({
                "t": "resumed",
                "d": { "session_id": sid, "seq": latest_seq, "replayed": replayed_count }
            });
            let ack_frame = match wire_fmt {
                crate::hub::WireFormat::Json => Message::Text(ack_val.to_string().into()),
                crate::hub::WireFormat::MsgPack => rmp_serde::to_vec_named(&ack_val)
                    .map(|b| Message::Binary(b.into()))
                    .unwrap_or_else(|_| Message::Text(ack_val.to_string().into())),
            };
            if socket.send(ack_frame).await.is_err() {
                drop(rx);
                s.hub.prune(&user).await;
                return;
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    if !resumed {
        let (session_id, seq) = s.hub.session_info(&user).await;
        let mut ready_val = build_ready_payload(&s, &user, wire_fmt, &ready_flags).await;
        if let Some(d) = ready_val.get_mut("d").and_then(|v| v.as_object_mut()) {
            d.insert("session_id".to_string(), json!(session_id));
            d.insert("seq".to_string(), json!(seq));
        }
        let ready_frame = match wire_fmt {
            crate::hub::WireFormat::Json => Message::Text(ready_val.to_string().into()),
            crate::hub::WireFormat::MsgPack => match rmp_serde::to_vec_named(&ready_val) {
                Ok(bytes) => Message::Binary(bytes.into()),
                Err(_) => Message::Text(ready_val.to_string().into()),
            },
        };
        if socket.send(ready_frame).await.is_err() {
            drop(rx);
            s.hub.prune(&user).await;
            return;
        }
    }
    if went_online {
        broadcast_presence_status(&s, &user).await;
    }

    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await; // consume immediate initial tick
    let mut awaiting_pong = false;

    loop {
        tokio::select! {
            out = rx.recv_frame() => match out {
                Some(frame) => {
                    // Drop any in-flight frames already delivered during the resume replay window.
                    if replayed_watermark > 0
                        && let Some(fseq) = BoundRx::frame_seq(&frame)
                        && fseq <= replayed_watermark
                    {
                        continue;
                    }
                    if socket.send(frame).await.is_err() {
                        break;
                    }
                }
                None => {
                    let shutting_down = s.shutting_down.load(std::sync::atomic::Ordering::Relaxed);
                    let close = if shutting_down {
                        CloseFrame {
                            code: 1001,
                            reason: "server shutting down".into(),
                        }
                    } else {
                        CloseFrame {
                            code: 4001,
                            reason: "session closed".into(),
                        }
                    };
                    let _ = socket.send(Message::Close(Some(close))).await;
                    break;
                }
            },
            _ = ping.tick() => {
                if awaiting_pong {
                    break; // peer stopped responding to heartbeats
                }
                awaiting_pong = true;
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Text(t))) => {
                    awaiting_pong = false;
                    handle_client_msg(&s, &user, socket_id, t.as_str()).await;
                }
                Some(Ok(Message::Binary(bin))) => {
                    awaiting_pong = false;
                    handle_client_msgpack(&s, &user, socket_id, &bin).await;
                }
                Some(Ok(Message::Pong(_))) => {
                    awaiting_pong = false;
                }
                Some(Ok(Message::Ping(p))) => {
                    awaiting_pong = false;
                    let _ = socket.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
            },
        }
    }
    drop(rx);
    let went_offline = s.hub.prune(&user).await;
    // A dropped connection leaves the voice channel.
    if let Some(old) = s.hub.voice_leave(&user, Some(socket_id)).await {
        let snap = s.hub.get_voice_channel_status(&old.channel_id).await;
        broadcast_voice_status(&s, &old.guild_id, &snap).await;
        broadcast_voice(&s, &old.guild_id.clone(), &old, false).await;
    }
    // If the user now has no active connections, broadcast offline presence, clear activity/rich presence/whisper, and end open sessions/calls.
    if went_offline {
        broadcast_presence_status(&s, &user).await;
        if let Some((old_guild, targets)) = s.hub.clear_whisper(&user).await {
            for uid in targets {
                s.hub
                    .send(
                        &uid,
                        "voice.whisper_stop",
                        json!({ "guild_id": old_guild, "from_id": user }),
                    )
                    .await;
            }
        }
        if s.hub.clear_activity(&user, None).await {
            crate::games::broadcast_activity(&s, &user, None).await;
        }
        let _ = sqlx::query("DELETE FROM user_rich_presence WHERE user_id = ?")
            .bind(&user)
            .execute(&s.db)
            .await;
        let _ = crate::remote::end_sessions_for_user(&s, &user).await;
        let _ = crate::calls::end_calls_for_user(&s, &user).await;
    }
}
