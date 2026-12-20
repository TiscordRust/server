//! Direct Messages (1-on-1 between friends) and user blocks.
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    new_id, now,
};

pub async fn is_blocked_either(s: &AppState, a: &str, b: &str) -> ApiResult<bool> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM blocks WHERE (blocker_id = ?1 AND blocked_id = ?2) OR (blocker_id = ?2 AND blocked_id = ?1)",
    )
    .bind(a)
    .bind(b)
    .fetch_optional(&s.db)
    .await?;
    Ok(row.is_some())
}

pub async fn are_friends(s: &AppState, a: &str, b: &str) -> ApiResult<bool> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM friendships WHERE owner_id = ?1 AND friend_id = ?2 AND status = 'accepted'",
    )
    .bind(a)
    .bind(b)
    .fetch_optional(&s.db)
    .await?;
    Ok(row.is_some())
}

// ---------- blocks ----------

pub async fn block_user(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(target): Path<String>,
) -> ApiResult<Json<Value>> {
    if target == me {
        return Err(ApiError::BadRequest("cannot block yourself"));
    }
    let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM users WHERE id = ?")
        .bind(&target)
        .fetch_optional(&s.db)
        .await?;
    if exists.is_none() {
        return Err(ApiError::NotFound);
    }
    let mut tx = s.db.begin().await?;
    sqlx::query(
        "INSERT OR IGNORE INTO blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)",
    )
    .bind(&me)
    .bind(&target)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM friendships WHERE (owner_id = ?1 AND friend_id = ?2) OR (owner_id = ?2 AND friend_id = ?1)",
    )
    .bind(&me)
    .bind(&target)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    crate::remote::end_sessions_between(&s, &me, &target).await?;
    crate::calls::end_calls_between(&s, &me, &target).await?;
    for uid in [&me, &target] {
        s.hub.send(uid, "friend.updated", json!({ "by": me })).await;
    }
    Ok(Json(json!({ "blocked": true })))
}

pub async fn unblock_user(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(target): Path<String>,
) -> ApiResult<Json<Value>> {
    sqlx::query("DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?")
        .bind(&me)
        .bind(&target)
        .execute(&s.db)
        .await?;
    s.hub.send(&me, "friend.updated", json!({ "by": me })).await;
    Ok(Json(json!({ "blocked": false })))
}

// ---------- direct messages ----------

#[derive(Serialize, Deserialize, Clone)]
pub struct DmMessageOut {
    pub id: String,
    pub sender_id: String,
    pub sender: String,
    pub sender_avatar_updated_at: Option<i64>,
    pub recipient_id: String,
    pub content: String,
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub attachment: Option<crate::uploads::AttachmentOut>,
    pub attachments: Vec<crate::uploads::AttachmentOut>,
    pub reply_to: Option<crate::rich::ReplyRef>,
    pub reactions: Vec<crate::rich::ReactionOut>,
    pub encryption_version: i64,
    pub e2ee_epoch: Option<i64>,
    pub sender_device_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct DmMessageRow {
    id: String,
    sender_id: String,
    sender: String,
    sender_avatar_updated_at: Option<i64>,
    recipient_id: String,
    content: String,
    created_at: i64,
    edited_at: Option<i64>,
    att_id: Option<String>,
    att_filename: Option<String>,
    att_mime: Option<String>,
    att_size: Option<i64>,
    rep_id: Option<String>,
    rep_author: Option<String>,
    rep_content: Option<String>,
    encryption_version: i64,
    e2ee_epoch: Option<i64>,
    sender_device_id: Option<String>,
    rep_enc_ver: Option<i64>,
}

impl DmMessageRow {
    fn into_out(
        self,
        reactions: Vec<crate::rich::ReactionOut>,
        mut attachments: Vec<crate::uploads::AttachmentOut>,
    ) -> DmMessageOut {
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
        DmMessageOut {
            id: self.id,
            sender_id: self.sender_id,
            sender: self.sender,
            sender_avatar_updated_at: self.sender_avatar_updated_at,
            recipient_id: self.recipient_id,
            content: self.content,
            created_at: self.created_at,
            edited_at: self.edited_at,
            attachment,
            attachments,
            reply_to,
            reactions,
            encryption_version: self.encryption_version,
            e2ee_epoch: self.e2ee_epoch,
            sender_device_id: self.sender_device_id,
        }
    }
}

#[derive(Deserialize)]
pub struct DmHistoryQuery {
    before: Option<i64>,
    after: Option<i64>,
    before_id: Option<String>,
    after_id: Option<String>,
    nearby: Option<String>,
    limit: Option<i64>,
    q: Option<String>,
}

#[derive(Deserialize)]
pub struct DmBody {
    #[serde(default)]
    content: String,
    #[serde(default)]
    attachment_id: Option<String>,
    #[serde(default)]
    attachment_ids: Vec<String>,
    #[serde(default)]
    reply_to_id: Option<String>,
    #[serde(default)]
    encryption_version: i64,
    #[serde(default)]
    e2ee_epoch: Option<i64>,
    #[serde(default)]
    sender_device_id: Option<String>,
}

async fn load_dm_reply(
    s: &AppState,
    a: &str,
    b: &str,
    reply_id: &str,
) -> ApiResult<crate::rich::ReplyRef> {
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT m.id, u.username, m.content, m.encryption_version FROM dm_messages m JOIN users u ON u.id = m.sender_id
         WHERE m.id = ?1 AND ((m.sender_id = ?2 AND m.recipient_id = ?3) OR (m.sender_id = ?3 AND m.recipient_id = ?2))",
    )
    .bind(reply_id)
    .bind(a)
    .bind(b)
    .fetch_optional(&s.db)
    .await?;
    let (id, author, content, enc_ver) = row.ok_or(ApiError::BadRequest(
        "referenced message not found in this conversation",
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

#[derive(sqlx::FromRow)]
struct ConversationRow {
    id: String,
    username: String,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    last_at: i64,
}

pub async fn list_conversations(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Value>> {
    let rows: Vec<ConversationRow> = sqlx::query_as(
        "SELECT u.id, u.username, u.status_text, u.avatar_updated_at, MAX(m.created_at) AS last_at
         FROM dm_messages m
         JOIN users u ON u.id = CASE WHEN m.sender_id = ?1 THEN m.recipient_id ELSE m.sender_id END
         WHERE m.sender_id = ?1 OR m.recipient_id = ?1
         GROUP BY u.id, u.username, u.status_text, u.avatar_updated_at
         ORDER BY last_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(json!({
            "id": r.id,
            "username": r.username,
            "status_text": r.status_text,
            "avatar_updated_at": r.avatar_updated_at,
            "last_message_at": r.last_at,
            "online": s.hub.is_online(&r.id).await,
        }));
    }
    Ok(Json(Value::Array(out)))
}

const DM_MSG_SELECT: &str =
    "SELECT m.id, m.sender_id, u.username AS sender, u.avatar_updated_at AS sender_avatar_updated_at,
            m.recipient_id, m.content, m.created_at, m.edited_at,
            a.id AS att_id, a.filename AS att_filename, a.mime AS att_mime, a.size AS att_size,
            rm.id AS rep_id, ru.username AS rep_author, rm.content AS rep_content,
            m.encryption_version, m.e2ee_epoch, m.sender_device_id, rm.encryption_version AS rep_enc_ver
     FROM dm_messages m
     JOIN users u ON u.id = m.sender_id
     LEFT JOIN attachments a ON a.id = m.attachment_id
     LEFT JOIN dm_messages rm ON rm.id = m.reply_to_id
     LEFT JOIN users ru ON ru.id = rm.sender_id";

pub async fn list_saved_messages(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Query(q): Query<DmHistoryQuery>,
) -> ApiResult<Json<Vec<DmMessageOut>>> {
    let me_peer = me.clone();
    list_dm_messages(State(s), AuthUser(me), Path(me_peer), Query(q)).await
}

pub async fn post_saved_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
    Json(b): Json<DmBody>,
) -> ApiResult<Json<DmMessageOut>> {
    let me_peer = me.clone();
    post_dm_message(State(s), AuthUser(me), headers, Path(me_peer), Json(b)).await
}

pub async fn list_dm_messages(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(peer): Path<String>,
    Query(q): Query<DmHistoryQuery>,
) -> ApiResult<Json<Vec<DmMessageOut>>> {
    if peer != me {
        let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM users WHERE id = ?")
            .bind(&peer)
            .fetch_optional(&s.db)
            .await?;
        if exists.is_none() {
            return Err(ApiError::NotFound);
        }
    }
    let lim = q.limit.unwrap_or(50).clamp(1, 100);
    let search = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty());

    let rows: Vec<DmMessageRow> = if let Some(nearby_id) =
        q.nearby.as_deref().map(str::trim).filter(|v| !v.is_empty())
    {
        let target: Option<(i64, i64)> = sqlx::query_as(
            "SELECT created_at, rowid FROM dm_messages
             WHERE id = ?1 AND ((sender_id = ?2 AND recipient_id = ?3) OR (sender_id = ?3 AND recipient_id = ?2))",
        )
        .bind(nearby_id)
        .bind(&me)
        .bind(&peer)
        .fetch_optional(&s.db)
        .await?;
        let (t_ts, t_rowid) = target.ok_or(ApiError::NotFound)?;
        let eff_lim = lim.max(3);
        let half_before = eff_lim / 2;
        let half_after = eff_lim - half_before - 1;

        let mut before_rows: Vec<DmMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{DM_MSG_SELECT}
             WHERE ((m.sender_id = ?1 AND m.recipient_id = ?2) OR (m.sender_id = ?2 AND m.recipient_id = ?1))
               AND (m.created_at < ?3 OR (m.created_at = ?3 AND m.rowid <= ?4))
             ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?5"
        )))
        .bind(&me)
        .bind(&peer)
        .bind(t_ts)
        .bind(t_rowid)
        .bind(half_before + 1)
        .fetch_all(&s.db)
        .await?;
        before_rows.reverse();

        let after_rows: Vec<DmMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{DM_MSG_SELECT}
             WHERE ((m.sender_id = ?1 AND m.recipient_id = ?2) OR (m.sender_id = ?2 AND m.recipient_id = ?1))
               AND (m.created_at > ?3 OR (m.created_at = ?3 AND m.rowid > ?4))
             ORDER BY m.created_at ASC, m.rowid ASC LIMIT ?5"
        )))
        .bind(&me)
        .bind(&peer)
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
        let mut r: Vec<DmMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{DM_MSG_SELECT}
             WHERE ((m.sender_id = ?1 AND m.recipient_id = ?2) OR (m.sender_id = ?2 AND m.recipient_id = ?1))
               AND (m.created_at, m.rowid) < (?3, COALESCE((SELECT rowid FROM dm_messages WHERE id = ?4), 0)) AND m.encryption_version = 0 AND m.content LIKE ?5 ESCAPE '\\'
             ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?6"
        )))
        .bind(&me)
        .bind(&peer)
        .bind(q.before.unwrap_or(i64::MAX))
        .bind(&q.before_id)
        .bind(crate::rich::escape_like(term))
        .bind(lim)
        .fetch_all(&s.db)
        .await?;
        r.reverse();
        r
    } else if let Some(after_ts) = q.after {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{DM_MSG_SELECT}
             WHERE ((m.sender_id = ?1 AND m.recipient_id = ?2) OR (m.sender_id = ?2 AND m.recipient_id = ?1))
               AND (m.created_at, m.rowid) > (?3, COALESCE((SELECT rowid FROM dm_messages WHERE id = ?4), 9223372036854775807))
             ORDER BY m.created_at ASC, m.rowid ASC LIMIT ?5"
        )))
        .bind(&me)
        .bind(&peer)
        .bind(after_ts)
        .bind(&q.after_id)
        .bind(lim)
        .fetch_all(&s.db)
        .await?
    } else {
        let mut r: Vec<DmMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{DM_MSG_SELECT}
             WHERE ((m.sender_id = ?1 AND m.recipient_id = ?2) OR (m.sender_id = ?2 AND m.recipient_id = ?1))
               AND (m.created_at, m.rowid) < (?3, COALESCE((SELECT rowid FROM dm_messages WHERE id = ?4), 0))
             ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?5"
        )))
        .bind(&me)
        .bind(&peer)
        .bind(q.before.unwrap_or(i64::MAX))
        .bind(&q.before_id)
        .bind(lim)
        .fetch_all(&s.db)
        .await?;
        r.reverse();
        r
    };
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let att_kind = "dm";
    let mut rx_map = crate::rich::load_reactions(&s, true, &ids, &me).await?;
    let mut att_map = crate::uploads::load_message_attachments_map(&s, att_kind, &ids).await?;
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

pub async fn post_dm_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
    Path(peer): Path<String>,
    Json(b): Json<DmBody>,
) -> ApiResult<Json<DmMessageOut>> {
    let scope_key = format!("dm_msg:{peer}");
    let idemp_key = match s.idempotency.begin(&me, &scope_key, &headers).await? {
        crate::unreads::IdempCheck::Cached(v) => {
            let cached: DmMessageOut =
                serde_json::from_value(v).map_err(|e| ApiError::Internal(e.to_string()))?;
            return Ok(Json(cached));
        }
        crate::unreads::IdempCheck::Proceed(k) => Some(k),
        crate::unreads::IdempCheck::NoKey => None,
    };

    let res = post_dm_message_inner(&s, &me, peer, b).await;
    if let Some(ref k) = idemp_key {
        match &res {
            Ok(msg) => s.idempotency.complete(&me, &scope_key, k, msg).await,
            Err(_) => s.idempotency.abort(&me, &scope_key, k).await,
        }
    }
    Ok(Json(res?))
}

pub(crate) async fn require_dm_access(s: &AppState, me: &str, peer: &str) -> ApiResult<()> {
    if peer != me {
        if is_blocked_either(s, me, peer).await? {
            return Err(ApiError::Forbidden("cannot message this user"));
        }
        if !are_friends(s, me, peer).await? {
            let shared_guild: bool = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM guild_members a
                 JOIN guild_members b ON a.guild_id = b.guild_id
                 WHERE a.user_id = ? AND b.user_id = ?",
            )
            .bind(me)
            .bind(peer)
            .fetch_one(&s.db)
            .await?
                > 0;
            if !shared_guild
                || !crate::p2_features::recipient_allows_non_friend_dm(&s.db, peer).await?
            {
                return Err(ApiError::Forbidden(
                    "you can only message friends or mutual guild members who allow DMs",
                ));
            }
        }
    }
    Ok(())
}

async fn post_dm_message_inner(
    s: &AppState,
    me: &str,
    peer: String,
    b: DmBody,
) -> ApiResult<DmMessageOut> {
    s.action_limiter.check_message(me)?;
    let is_saved = peer == me;
    require_dm_access(s, me, &peer).await?;
    if b.encryption_version != 1 {
        return Err(ApiError::BadRequest("encrypted messages required"));
    }
    let enc_ver = 1;
    let max_len = if enc_ver > 0 { 24_000 } else { 4000 };
    let content = b.content.trim();
    if content.len() > max_len {
        return Err(ApiError::BadRequest("message exceeds maximum size"));
    }
    let att_kind = if is_saved { "saved" } else { "dm" };
    let attachments = match crate::uploads::resolve_and_verify_attachments(
        s,
        me,
        att_kind,
        &peer,
        b.attachment_id.as_deref(),
        &b.attachment_ids,
    )
    .await
    {
        Ok(list) => list,
        Err(_) if is_saved => {
            crate::uploads::resolve_and_verify_attachments(
                s,
                me,
                "dm",
                &peer,
                b.attachment_id.as_deref(),
                &b.attachment_ids,
            )
            .await?
        }
        Err(e) => return Err(e),
    };
    let attachment = attachments.first().cloned();
    let reply_to = match b.reply_to_id.as_deref() {
        Some(rid) if !rid.is_empty() => Some(load_dm_reply(s, me, &peer, rid).await?),
        _ => None,
    };
    if content.is_empty() && attachments.is_empty() {
        return Err(ApiError::BadRequest("message must not be empty"));
    }
    let id = new_id();
    let created_at = now();
    let e2ee_epoch = if enc_ver > 0 { b.e2ee_epoch } else { None };
    let sender_device_id = if enc_ver > 0 {
        b.sender_device_id
    } else {
        None
    };
    let mut tx = crate::e2ee::message_write(
        s,
        me,
        &crate::e2ee::dm_group(me, &peer),
        enc_ver > 0,
        e2ee_epoch,
        sender_device_id.as_deref(),
        content,
    )
    .await?;
    sqlx::query(
        "INSERT INTO dm_messages (id, sender_id, recipient_id, content, created_at, attachment_id, reply_to_id, encryption_version, e2ee_epoch, sender_device_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(me)
    .bind(&peer)
    .bind(content)
    .bind(created_at)
    .bind(attachment.as_ref().map(|a| a.id.as_str()))
    .bind(reply_to.as_ref().map(|r| r.id.as_str()))
    .bind(enc_ver)
    .bind(e2ee_epoch)
    .bind(&sender_device_id)
    .execute(&mut *tx)
    .await?;
    crate::uploads::link_message_attachments(&mut tx, "dm", &id, &attachments).await?;
    tx.commit().await?;
    let (sender, sender_avatar_updated_at): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(me)
            .fetch_one(&s.db)
            .await?;
    let msg = DmMessageOut {
        id,
        sender_id: me.to_string(),
        sender,
        sender_avatar_updated_at,
        recipient_id: peer.clone(),
        content: content.to_string(),
        created_at,
        edited_at: None,
        attachment,
        attachments,
        reply_to,
        reactions: Vec::new(),
        encryption_version: enc_ver,
        e2ee_epoch,
        sender_device_id,
    };
    crate::unreads::mark_sent(s, me, "dm", &peer, &msg.id).await;
    s.hub.send(me, "dm.message", &msg).await;
    if !is_saved {
        s.hub.send(&peer, "dm.message", &msg).await;
        s.push.conversation("dm", &peer, me, &msg.id, None);
    }
    Ok(msg)
}

#[derive(sqlx::FromRow)]
struct DmEditRow {
    sender_id: String,
    recipient_id: String,
    created_at: i64,
    attachment_id: Option<String>,
    reply_to_id: Option<String>,
    encryption_version: i64,
    e2ee_epoch: Option<i64>,
    sender_device_id: Option<String>,
}

pub async fn edit_dm_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((peer, msg_id)): Path<(String, String)>,
    Json(b): Json<DmBody>,
) -> ApiResult<Json<DmMessageOut>> {
    let content = b.content.trim();
    let row: Option<DmEditRow> = sqlx::query_as(
        "SELECT sender_id, recipient_id, created_at, attachment_id, reply_to_id, encryption_version, e2ee_epoch, sender_device_id
         FROM dm_messages
         WHERE id = ? AND ((sender_id = ?2 AND recipient_id = ?3) OR (sender_id = ?3 AND recipient_id = ?2))",
    )
    .bind(&msg_id)
    .bind(&me)
    .bind(&peer)
    .fetch_optional(&s.db)
    .await?;
    let existing = row.ok_or(ApiError::NotFound)?;
    if b.encryption_version != 1 || b.encryption_version != existing.encryption_version {
        return Err(ApiError::BadRequest(
            "editing cannot change message encryption",
        ));
    }
    let max_len = if existing.encryption_version > 0 {
        24_000
    } else {
        4000
    };
    if content.is_empty() || content.len() > max_len {
        return Err(ApiError::BadRequest("message size out of range"));
    }
    if existing.sender_id != me {
        return Err(ApiError::Forbidden("you can only edit your own messages"));
    }
    let edited_at = now();
    let next_epoch = if existing.encryption_version > 0 {
        b.e2ee_epoch.or(existing.e2ee_epoch)
    } else {
        existing.e2ee_epoch
    };
    let next_dev = if existing.encryption_version > 0 {
        b.sender_device_id.or(existing.sender_device_id)
    } else {
        existing.sender_device_id
    };
    let mut tx = crate::e2ee::message_write(
        &s,
        &me,
        &crate::e2ee::dm_group(&me, &peer),
        existing.encryption_version > 0,
        next_epoch,
        next_dev.as_deref(),
        content,
    )
    .await?;
    sqlx::query("UPDATE dm_messages SET content = ?, edited_at = ?, e2ee_epoch = ?, sender_device_id = ? WHERE id = ?")
        .bind(content)
        .bind(edited_at)
        .bind(next_epoch)
        .bind(&next_dev)
        .bind(&msg_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let (sender, sender_avatar_updated_at): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(&me)
            .fetch_one(&s.db)
            .await?;
    let att_kind = "dm";
    let mut att_map =
        crate::uploads::load_message_attachments_map(&s, att_kind, std::slice::from_ref(&msg_id))
            .await?;
    let mut attachments = att_map.remove(&msg_id).unwrap_or_default();
    if attachments.is_empty()
        && let Some(aid) = existing.attachment_id
        && let Some(att) = crate::uploads::load_attachment(&s, &aid).await?
    {
        attachments.push(att);
    }
    let attachment = attachments.first().cloned();
    let reply_to = match existing.reply_to_id {
        Some(rid) => load_dm_reply(&s, &me, &peer, &rid).await.ok(),
        None => None,
    };
    let mut rx_map =
        crate::rich::load_reactions(&s, true, std::slice::from_ref(&msg_id), &me).await?;
    let reactions = rx_map.remove(&msg_id).unwrap_or_default();
    let msg = DmMessageOut {
        id: msg_id,
        sender_id: existing.sender_id,
        sender,
        sender_avatar_updated_at,
        recipient_id: existing.recipient_id.clone(),
        content: content.to_string(),
        created_at: existing.created_at,
        edited_at: Some(edited_at),
        attachment,
        attachments,
        reply_to,
        reactions,
        encryption_version: existing.encryption_version,
        e2ee_epoch: next_epoch,
        sender_device_id: next_dev,
    };
    s.hub.send(&me, "dm.updated", &msg).await;
    if existing.recipient_id != me {
        s.hub.send(&existing.recipient_id, "dm.updated", &msg).await;
    }
    Ok(Json(msg))
}

pub async fn delete_dm_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((peer, msg_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT sender_id, recipient_id, attachment_id FROM dm_messages
         WHERE id = ? AND ((sender_id = ?2 AND recipient_id = ?3) OR (sender_id = ?3 AND recipient_id = ?2))",
    )
    .bind(&msg_id)
    .bind(&me)
    .bind(&peer)
    .fetch_optional(&s.db)
    .await?;
    let (sender_id, recipient_id, att_id) = row.ok_or(ApiError::NotFound)?;
    if sender_id != me {
        return Err(ApiError::Forbidden("you can only delete your own messages"));
    }
    sqlx::query("DELETE FROM dm_messages WHERE id = ?")
        .bind(&msg_id)
        .execute(&s.db)
        .await?;
    let att_kind = "dm";
    crate::uploads::cleanup_message_attachments(&s, att_kind, &msg_id, att_id.as_deref()).await;
    let payload = json!({ "id": msg_id, "sender_id": sender_id, "recipient_id": recipient_id });
    s.hub.send(&me, "dm.deleted", &payload).await;
    if recipient_id != me {
        s.hub.send(&recipient_id, "dm.deleted", &payload).await;
    }
    Ok(Json(json!({ "deleted": true })))
}
