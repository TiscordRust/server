//! Group Direct Messages (`dm_groups`) between friends (up to 25 members),
//! supporting multi-attachments, replies, reactions, `(created_at, rowid)`-exact `nearby`
//! jumps, `Idempotency-Key` deduplication, Write-Coalescing `Acker` unreads, LiveKit group
//! voice/video room tokens, and optional Post-Quantum E2EE (`gdm:<group_id>`).

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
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

pub const MAX_GROUP_MEMBERS: usize = 25;

#[derive(Serialize, Deserialize, Clone)]
pub struct GroupMemberOut {
    pub id: String,
    pub username: String,
    pub avatar_updated_at: Option<i64>,
    pub joined_at: i64,
    pub online: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct DmGroupOut {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub is_encrypted: bool,
    pub created_at: i64,
    pub last_message_at: i64,
    pub members: Vec<GroupMemberOut>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct GroupMessageOut {
    pub id: String,
    pub group_id: String,
    pub author_id: String,
    pub author: String,
    pub author_avatar_updated_at: Option<i64>,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_event: Option<String>,
    pub created_at: i64,
    pub edited_at: Option<i64>,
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
struct GroupRow {
    id: String,
    name: String,
    owner_id: String,
    is_encrypted: i64,
    created_at: i64,
    last_message_at: i64,
}

#[derive(sqlx::FromRow)]
struct GroupMemberRow {
    group_id: String,
    id: String,
    username: String,
    avatar_updated_at: Option<i64>,
    joined_at: i64,
}

pub async fn is_group_member(s: &AppState, group_id: &str, user_id: &str) -> ApiResult<bool> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM dm_group_members WHERE group_id = ? AND user_id = ?")
            .bind(group_id)
            .bind(user_id)
            .fetch_optional(&s.db)
            .await?;
    Ok(row.is_some())
}

pub async fn group_member_ids(s: &AppState, group_id: &str) -> ApiResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT user_id FROM dm_group_members WHERE group_id = ? ORDER BY joined_at ASC",
    )
    .bind(group_id)
    .fetch_all(&s.db)
    .await?;
    Ok(rows.into_iter().map(|(u,)| u).collect())
}

async fn load_group_out(s: &AppState, group_id: &str) -> ApiResult<DmGroupOut> {
    let row: GroupRow = sqlx::query_as(
        "SELECT g.id, g.name, g.owner_id, g.is_encrypted, g.created_at,
                COALESCE((SELECT MAX(m.created_at) FROM dm_group_messages m WHERE m.group_id = g.id), g.created_at) AS last_message_at
         FROM dm_groups g WHERE g.id = ?",
    )
    .bind(group_id)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    let mrows: Vec<GroupMemberRow> = sqlx::query_as(
        "SELECT gm.group_id, u.id, u.username, u.avatar_updated_at, gm.joined_at
         FROM dm_group_members gm
         JOIN users u ON u.id = gm.user_id
         WHERE gm.group_id = ?
         ORDER BY gm.joined_at ASC, u.username ASC",
    )
    .bind(group_id)
    .fetch_all(&s.db)
    .await?;

    let mut members = Vec::with_capacity(mrows.len());
    for m in mrows {
        let _ = &m.group_id;
        members.push(GroupMemberOut {
            online: s.hub.is_online(&m.id).await,
            id: m.id,
            username: m.username,
            avatar_updated_at: m.avatar_updated_at,
            joined_at: m.joined_at,
        });
    }

    Ok(DmGroupOut {
        id: row.id,
        name: row.name,
        owner_id: row.owner_id,
        is_encrypted: row.is_encrypted != 0,
        created_at: row.created_at,
        last_message_at: row.last_message_at,
        members,
    })
}

pub async fn list_groups(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Vec<DmGroupOut>>> {
    let rows: Vec<GroupRow> = sqlx::query_as(
        "SELECT g.id, g.name, g.owner_id, g.is_encrypted, g.created_at,
                COALESCE((SELECT MAX(m.created_at) FROM dm_group_messages m WHERE m.group_id = g.id), g.created_at) AS last_message_at
         FROM dm_groups g
         JOIN dm_group_members gm ON gm.group_id = g.id AND gm.user_id = ?
         ORDER BY last_message_at DESC, g.created_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;

    if rows.is_empty() {
        return Ok(Json(Vec::new()));
    }

    let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(
        "SELECT gm.group_id, u.id, u.username, u.avatar_updated_at, gm.joined_at
         FROM dm_group_members gm
         JOIN users u ON u.id = gm.user_id
         WHERE gm.group_id IN (",
    );
    let mut sep = qb.separated(", ");
    for r in &rows {
        sep.push_bind(&r.id);
    }
    sep.push_unseparated(") ORDER BY gm.joined_at ASC, u.username ASC");
    let mrows: Vec<GroupMemberRow> = qb.build_query_as().fetch_all(&s.db).await?;

    let mut by_group: HashMap<String, Vec<GroupMemberOut>> = HashMap::new();
    for m in mrows {
        let online = s.hub.is_online(&m.id).await;
        by_group
            .entry(m.group_id)
            .or_default()
            .push(GroupMemberOut {
                id: m.id,
                username: m.username,
                avatar_updated_at: m.avatar_updated_at,
                joined_at: m.joined_at,
                online,
            });
    }

    let out = rows
        .into_iter()
        .map(|r| {
            let members = by_group.remove(&r.id).unwrap_or_default();
            DmGroupOut {
                id: r.id,
                name: r.name,
                owner_id: r.owner_id,
                is_encrypted: r.is_encrypted != 0,
                created_at: r.created_at,
                last_message_at: r.last_message_at,
                members,
            }
        })
        .collect();
    Ok(Json(out))
}

pub async fn get_group(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
) -> ApiResult<Json<DmGroupOut>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    Ok(Json(load_group_out(&s, &group_id).await?))
}

#[derive(Deserialize)]
pub struct CreateGroupBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub member_ids: Vec<String>,
}

pub async fn create_group(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<CreateGroupBody>,
) -> ApiResult<Json<DmGroupOut>> {
    let mut unique_peers: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(me.clone());
    for raw_uid in &b.member_ids {
        let uid = raw_uid.trim();
        if uid.is_empty() || !seen.insert(uid.to_string()) {
            continue;
        }
        if crate::dm::is_blocked_either(&s, &me, uid).await? {
            return Err(ApiError::Forbidden("cannot add a blocked user to a group"));
        }
        if !crate::dm::are_friends(&s, &me, uid).await? {
            return Err(ApiError::Forbidden(
                "you can only add accepted friends to a group DM",
            ));
        }
        unique_peers.push(uid.to_string());
    }

    if unique_peers.is_empty() {
        return Err(ApiError::BadRequest(
            "select at least one friend to start a group DM",
        ));
    }
    if unique_peers.len() + 1 > MAX_GROUP_MEMBERS {
        return Err(ApiError::BadRequest("group DM can have at most 25 members"));
    }

    let mut all_ids = Vec::with_capacity(unique_peers.len() + 1);
    all_ids.push(me.clone());
    all_ids.extend(unique_peers);

    let resolved_name = match b.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(custom) => {
            if custom.chars().count() > 64 {
                return Err(ApiError::BadRequest(
                    "group name must be at most 64 characters",
                ));
            }
            custom.to_string()
        }
        None => {
            let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> =
                sqlx::QueryBuilder::new("SELECT username FROM users WHERE id IN (");
            let mut sep = qb.separated(", ");
            for uid in &all_ids {
                sep.push_bind(uid);
            }
            sep.push_unseparated(") ORDER BY username ASC");
            let names: Vec<(String,)> = qb.build_query_as().fetch_all(&s.db).await?;
            let joined: String = names
                .into_iter()
                .map(|(n,)| n)
                .collect::<Vec<_>>()
                .join(", ");
            joined.chars().take(64).collect()
        }
    };

    let id = new_id();
    let ts = now();
    let mut tx = s.db.begin().await?;
    sqlx::query(
        "INSERT INTO dm_groups (id, name, owner_id, is_encrypted, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&resolved_name)
    .bind(&me)
    .bind(1_i64)
    .bind(ts)
    .execute(&mut *tx)
    .await?;

    for uid in &all_ids {
        sqlx::query("INSERT INTO dm_group_members (group_id, user_id, joined_at) VALUES (?, ?, ?)")
            .bind(&id)
            .bind(uid)
            .bind(ts)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    let out = load_group_out(&s, &id).await?;
    for uid in &all_ids {
        s.hub.send(uid, "group.created", &out).await;
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct UpdateGroupBody {
    pub name: String,
}

pub async fn update_group(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
    Json(b): Json<UpdateGroupBody>,
) -> ApiResult<Json<DmGroupOut>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::BadRequest("group name must be 1-64 characters"));
    }
    sqlx::query("UPDATE dm_groups SET name = ? WHERE id = ?")
        .bind(name)
        .bind(&group_id)
        .execute(&s.db)
        .await?;
    let out = load_group_out(&s, &group_id).await?;
    for m in &out.members {
        s.hub.send(&m.id, "group.updated", &out).await;
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct AddGroupMemberBody {
    pub user_id: String,
}

pub async fn add_group_member(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
    Json(b): Json<AddGroupMemberBody>,
) -> ApiResult<Json<DmGroupOut>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let target = b.user_id.trim();
    if target.is_empty() {
        return Err(ApiError::BadRequest("user_id is required"));
    }
    if is_group_member(&s, &group_id, target).await? {
        return Ok(Json(load_group_out(&s, &group_id).await?));
    }
    if crate::dm::is_blocked_either(&s, &me, target).await? {
        return Err(ApiError::Forbidden("cannot add this user"));
    }
    if !crate::dm::are_friends(&s, &me, target).await? {
        return Err(ApiError::Forbidden(
            "you can only add friends to a group DM",
        ));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let cur_members: Vec<String> =
        sqlx::query_scalar("SELECT user_id FROM dm_group_members WHERE group_id = ?")
            .bind(&group_id)
            .fetch_all(&mut *tx)
            .await?;
    if !cur_members.contains(&me) || cur_members.iter().any(|id| id == target) {
        return Err(ApiError::BadRequest("group membership changed"));
    }
    if cur_members.len() >= MAX_GROUP_MEMBERS {
        return Err(ApiError::BadRequest(
            "group DM has reached the 25-member limit",
        ));
    }

    let ts = now();
    sqlx::query("INSERT INTO dm_group_members (group_id, user_id, joined_at) VALUES (?, ?, ?)")
        .bind(&group_id)
        .bind(target)
        .bind(ts)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let (is_enc,): (i64,) = sqlx::query_as("SELECT is_encrypted FROM dm_groups WHERE id = ?")
        .bind(&group_id)
        .fetch_one(&s.db)
        .await?;

    let out = load_group_out(&s, &group_id).await?;
    for m in &out.members {
        if m.id == target {
            s.hub.send(&m.id, "group.created", &out).await;
        } else {
            s.hub.send(&m.id, "group.updated", &out).await;
        }
    }

    // Record a clean system event message in non-encrypted groups.
    if is_enc == 0
        && let Ok((target_name,)) =
            sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = ?")
                .bind(target)
                .fetch_one(&s.db)
                .await
    {
        let _ = insert_system_group_message(
            &s,
            &group_id,
            &me,
            &format!("added @{target_name} to the group"),
            "member_added",
        )
        .await;
    }

    Ok(Json(out))
}

pub async fn remove_group_member(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((group_id, target_uid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let mut remaining: Vec<String> = sqlx::query_scalar(
        "SELECT user_id FROM dm_group_members WHERE group_id = ? ORDER BY joined_at, rowid",
    )
    .bind(&group_id)
    .fetch_all(&mut *tx)
    .await?;
    let grp: Option<(String, i64)> =
        sqlx::query_as("SELECT owner_id, is_encrypted FROM dm_groups WHERE id = ?")
            .bind(&group_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (owner_id, is_enc) = grp.ok_or(ApiError::NotFound)?;
    if !remaining.contains(&me) {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    if target_uid != me && owner_id != me {
        return Err(ApiError::Forbidden(
            "only the group owner can remove other members",
        ));
    }
    if !remaining.contains(&target_uid) {
        return Err(ApiError::NotFound);
    }

    let target_name: String = sqlx::query_scalar("SELECT username FROM users WHERE id = ?")
        .bind(&target_uid)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or_else(|| "User".to_string());

    sqlx::query("DELETE FROM dm_group_members WHERE group_id = ? AND user_id = ?")
        .bind(&group_id)
        .bind(&target_uid)
        .execute(&mut *tx)
        .await?;

    remaining.retain(|id| id != &target_uid);
    if remaining.is_empty() {
        sqlx::query("DELETE FROM dm_groups WHERE id = ?")
            .bind(&group_id)
            .execute(&mut *tx)
            .await?;
    } else if owner_id == target_uid {
        sqlx::query("UPDATE dm_groups SET owner_id = ? WHERE id = ?")
            .bind(&remaining[0])
            .bind(&group_id)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    s.hub
        .send(
            &target_uid,
            "group.deleted",
            json!({ "id": group_id, "kicked": target_uid != me }),
        )
        .await;

    crate::livekit::remove_participant(
        &s.config.media.default,
        &format!("group-{group_id}"),
        &target_uid,
    )
    .await;
    if remaining.is_empty() {
        return Ok(Json(json!({ "deleted": true })));
    }
    let out = load_group_out(&s, &group_id).await?;
    for uid in &remaining {
        s.hub.send(uid, "group.updated", &out).await;
    }

    if is_enc == 0 {
        let text = if target_uid == me {
            "left the group".to_string()
        } else {
            format!("removed @{target_name} from the group")
        };
        let _ = insert_system_group_message(&s, &group_id, &me, &text, "member_left").await;
    }

    Ok(Json(json!({ "removed": true })))
}

async fn insert_system_group_message(
    s: &AppState,
    group_id: &str,
    actor_id: &str,
    content: &str,
    event_kind: &str,
) -> ApiResult<()> {
    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO dm_group_messages (id, group_id, author_id, content, system_event, created_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(group_id)
    .bind(actor_id)
    .bind(content)
    .bind(event_kind)
    .bind(ts)
    .execute(&s.db)
    .await?;

    let (author, author_avatar_updated_at): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(actor_id)
            .fetch_one(&s.db)
            .await?;
    let msg = GroupMessageOut {
        id,
        group_id: group_id.to_string(),
        author_id: actor_id.to_string(),
        author,
        author_avatar_updated_at,
        content: content.to_string(),
        system_event: Some(event_kind.to_string()),
        created_at: ts,
        edited_at: None,
        attachment: None,
        attachments: Vec::new(),
        reply_to: None,
        reactions: Vec::new(),
        legacy_plaintext: false,
        encryption_version: 0,
        e2ee_epoch: None,
        sender_device_id: None,
    };
    for uid in group_member_ids(s, group_id).await? {
        s.hub.send(&uid, "group.message", &msg).await;
    }
    Ok(())
}

// ---------- Group Messages ----------

#[derive(sqlx::FromRow)]
struct GroupMessageRow {
    id: String,
    group_id: String,
    author_id: String,
    author: String,
    author_avatar_updated_at: Option<i64>,
    content: String,
    system_event: Option<String>,
    created_at: i64,
    edited_at: Option<i64>,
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

impl GroupMessageRow {
    fn into_out(
        self,
        reactions: Vec<crate::rich::ReactionOut>,
        mut attachments: Vec<crate::uploads::AttachmentOut>,
    ) -> GroupMessageOut {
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
        GroupMessageOut {
            id: self.id,
            group_id: self.group_id,
            author_id: self.author_id,
            author: self.author,
            author_avatar_updated_at: self.author_avatar_updated_at,
            content: self.content,
            system_event: self.system_event,
            created_at: self.created_at,
            edited_at: self.edited_at,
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

const GROUP_MSG_SELECT: &str =
    "SELECT m.id, m.group_id, m.author_id, u.username AS author, u.avatar_updated_at AS author_avatar_updated_at,
            m.content, m.system_event, m.created_at, m.edited_at,
            a.id AS att_id, a.filename AS att_filename, a.mime AS att_mime, a.size AS att_size,
            rm.id AS rep_id, ru.username AS rep_author, rm.content AS rep_content,
            m.legacy_plaintext, m.encryption_version, m.e2ee_epoch, m.sender_device_id, rm.encryption_version AS rep_enc_ver
     FROM dm_group_messages m
     JOIN users u ON u.id = m.author_id
     LEFT JOIN attachments a ON a.id = m.attachment_id
     LEFT JOIN dm_group_messages rm ON rm.id = m.reply_to_id
     LEFT JOIN users ru ON ru.id = rm.author_id";

#[derive(Deserialize)]
pub struct GroupHistoryQuery {
    before: Option<i64>,
    after: Option<i64>,
    before_id: Option<String>,
    after_id: Option<String>,
    nearby: Option<String>,
    limit: Option<i64>,
    q: Option<String>,
}

async fn load_group_reactions(
    s: &AppState,
    msg_ids: &[String],
    viewer_id: &str,
) -> ApiResult<HashMap<String, Vec<crate::rich::ReactionOut>>> {
    if msg_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(
        "SELECT message_id, emoji, user_id FROM dm_group_reactions WHERE message_id IN (",
    );
    let mut sep = qb.separated(", ");
    for id in msg_ids {
        sep.push_bind(id);
    }
    sep.push_unseparated(") ORDER BY created_at ASC");
    let rows: Vec<(String, String, String)> = qb.build_query_as().fetch_all(&s.db).await?;

    let mut grouped: HashMap<String, Vec<(String, usize, bool)>> = HashMap::new();
    for (msg_id, emoji, uid) in rows {
        let list = grouped.entry(msg_id).or_default();
        if let Some(entry) = list.iter_mut().find(|(e, _, _)| e == &emoji) {
            entry.1 += 1;
            if uid == viewer_id {
                entry.2 = true;
            }
        } else {
            list.push((emoji, 1, uid == viewer_id));
        }
    }
    Ok(grouped
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                v.into_iter()
                    .map(|(emoji, count, me)| crate::rich::ReactionOut { emoji, count, me })
                    .collect(),
            )
        })
        .collect())
}

pub async fn list_group_messages(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
    Query(q): Query<GroupHistoryQuery>,
) -> ApiResult<Json<Vec<GroupMessageOut>>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let (is_enc,): (i64,) = sqlx::query_as("SELECT is_encrypted FROM dm_groups WHERE id = ?")
        .bind(&group_id)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::NotFound)?;

    let search = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty());
    if is_enc != 0 && search.is_some() {
        return Err(ApiError::BadRequest(
            "server-side search is disabled in encrypted group DMs; use local search",
        ));
    }
    let lim = q.limit.unwrap_or(50).clamp(1, 100);

    let rows: Vec<GroupMessageRow> = if let Some(nearby_id) =
        q.nearby.as_deref().map(str::trim).filter(|v| !v.is_empty())
    {
        let target: Option<(i64, i64)> = sqlx::query_as(
            "SELECT created_at, rowid FROM dm_group_messages WHERE id = ? AND group_id = ?",
        )
        .bind(nearby_id)
        .bind(&group_id)
        .fetch_optional(&s.db)
        .await?;
        let (t_ts, t_rowid) = target.ok_or(ApiError::NotFound)?;
        let eff_lim = lim.max(3);
        let half_before = eff_lim / 2;
        let half_after = eff_lim - half_before - 1;

        let mut before_rows: Vec<GroupMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{GROUP_MSG_SELECT}
                 WHERE m.group_id = ? AND (m.created_at < ? OR (m.created_at = ? AND m.rowid <= ?))
                 ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
        )))
        .bind(&group_id)
        .bind(t_ts)
        .bind(t_ts)
        .bind(t_rowid)
        .bind(half_before + 1)
        .fetch_all(&s.db)
        .await?;
        before_rows.reverse();

        let after_rows: Vec<GroupMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{GROUP_MSG_SELECT}
                 WHERE m.group_id = ? AND (m.created_at > ? OR (m.created_at = ? AND m.rowid > ?))
                 ORDER BY m.created_at ASC, m.rowid ASC LIMIT ?"
        )))
        .bind(&group_id)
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
        let mut r: Vec<GroupMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{GROUP_MSG_SELECT}
                 WHERE m.group_id = ? AND (m.created_at, m.rowid) < (?, COALESCE((SELECT rowid FROM dm_group_messages WHERE id = ?), 0)) AND m.encryption_version = 0 AND m.content LIKE ? ESCAPE '\\'
                 ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
            )))
            .bind(&group_id)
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
                "{GROUP_MSG_SELECT}
                 WHERE m.group_id = ? AND (m.created_at, m.rowid) > (?, COALESCE((SELECT rowid FROM dm_group_messages WHERE id = ?), 9223372036854775807))
                 ORDER BY m.created_at ASC, m.rowid ASC LIMIT ?"
            )))
            .bind(&group_id)
            .bind(after_ts)
            .bind(&q.after_id)
            .bind(lim)
            .fetch_all(&s.db)
            .await?
    } else {
        let mut r: Vec<GroupMessageRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{GROUP_MSG_SELECT}
                 WHERE m.group_id = ? AND (m.created_at, m.rowid) < (?, COALESCE((SELECT rowid FROM dm_group_messages WHERE id = ?), 0))
                 ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?"
            )))
            .bind(&group_id)
            .bind(q.before.unwrap_or(i64::MAX))
            .bind(&q.before_id)
            .bind(lim)
            .fetch_all(&s.db)
            .await?;
        r.reverse();
        r
    };

    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let mut rx_map = load_group_reactions(&s, &ids, &me).await?;
    let mut att_map = crate::uploads::load_message_attachments_map(&s, "group", &ids).await?;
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
pub struct GroupMsgBody {
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub attachment_id: Option<String>,
    #[serde(default)]
    pub attachment_ids: Vec<String>,
    #[serde(default)]
    pub reply_to_id: Option<String>,
    #[serde(default)]
    pub encryption_version: i64,
    #[serde(default)]
    pub e2ee_epoch: Option<i64>,
    #[serde(default)]
    pub sender_device_id: Option<String>,
}

async fn load_group_reply(
    s: &AppState,
    group_id: &str,
    reply_id: &str,
) -> ApiResult<crate::rich::ReplyRef> {
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT m.id, u.username, m.content, m.encryption_version
         FROM dm_group_messages m JOIN users u ON u.id = m.author_id
         WHERE m.id = ? AND m.group_id = ?",
    )
    .bind(reply_id)
    .bind(group_id)
    .fetch_optional(&s.db)
    .await?;
    let (id, author, content, enc_ver) = row.ok_or(ApiError::BadRequest(
        "referenced message not found in this group",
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

pub async fn post_group_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Json(b): Json<GroupMsgBody>,
) -> ApiResult<Json<GroupMessageOut>> {
    let scope_key = format!("group_msg:{group_id}");
    let idemp_key = match s.idempotency.begin(&me, &scope_key, &headers).await? {
        crate::unreads::IdempCheck::Cached(v) => {
            let cached: GroupMessageOut =
                serde_json::from_value(v).map_err(|e| ApiError::Internal(e.to_string()))?;
            return Ok(Json(cached));
        }
        crate::unreads::IdempCheck::Proceed(k) => Some(k),
        crate::unreads::IdempCheck::NoKey => None,
    };

    let res = post_group_message_inner(&s, &me, group_id, b).await;
    if let Some(ref k) = idemp_key {
        match &res {
            Ok(msg) => s.idempotency.complete(&me, &scope_key, k, msg).await,
            Err(_) => s.idempotency.abort(&me, &scope_key, k).await,
        }
    }
    Ok(Json(res?))
}

async fn post_group_message_inner(
    s: &AppState,
    me: &str,
    group_id: String,
    b: GroupMsgBody,
) -> ApiResult<GroupMessageOut> {
    if !is_group_member(s, &group_id, me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    s.action_limiter.check_message(me)?;
    let (is_enc,): (i64,) = sqlx::query_as("SELECT is_encrypted FROM dm_groups WHERE id = ?")
        .bind(&group_id)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::NotFound)?;

    let content = b.content.trim();
    let enc_ver = if is_enc != 0 {
        if b.encryption_version != 1 {
            return Err(ApiError::BadRequest(
                "encrypted group DM requires PQ-E2EE envelope (encryption_version = 1)",
            ));
        }
        1
    } else {
        b.encryption_version.clamp(0, 1)
    };
    let max_len = if enc_ver > 0 { 24_000 } else { 4000 };
    if content.len() > max_len {
        return Err(ApiError::BadRequest("message exceeds maximum size"));
    }

    let attachments = crate::uploads::resolve_and_verify_attachments(
        s,
        me,
        "group",
        &group_id,
        b.attachment_id.as_deref(),
        &b.attachment_ids,
    )
    .await?;
    let attachment = attachments.first().cloned();
    let reply_to = match b.reply_to_id.as_deref() {
        Some(rid) if !rid.is_empty() => Some(load_group_reply(s, &group_id, rid).await?),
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
        &format!("gdm:{group_id}"),
        enc_ver > 0,
        e2ee_epoch,
        sender_device_id.as_deref(),
        content,
    )
    .await?;
    sqlx::query(
        "INSERT INTO dm_group_messages (id, group_id, author_id, content, attachment_id, reply_to_id, encryption_version, e2ee_epoch, sender_device_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&group_id)
    .bind(me)
    .bind(content)
    .bind(attachment.as_ref().map(|a| a.id.as_str()))
    .bind(reply_to.as_ref().map(|r| r.id.as_str()))
    .bind(enc_ver)
    .bind(e2ee_epoch)
    .bind(&sender_device_id)
    .bind(created_at)
    .execute(&mut *tx)
    .await?;

    crate::uploads::link_message_attachments(&mut tx, "group", &id, &attachments).await?;
    tx.commit().await?;

    let (author, author_avatar_updated_at): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(me)
            .fetch_one(&s.db)
            .await?;

    let msg = GroupMessageOut {
        id,
        group_id: group_id.clone(),
        author_id: me.to_string(),
        author,
        author_avatar_updated_at,
        content: content.to_string(),
        system_event: None,
        created_at,
        edited_at: None,
        attachment,
        attachments,
        reply_to,
        reactions: Vec::new(),
        legacy_plaintext: false,
        encryption_version: enc_ver,
        e2ee_epoch,
        sender_device_id,
    };

    let member_ids = group_member_ids(s, &group_id).await?;
    crate::unreads::mark_sent(s, me, "group", &group_id, &msg.id).await;
    s.push.conversation(
        "group",
        &group_id,
        me,
        &msg.id,
        (enc_ver == 0).then_some(content),
    );
    for uid in member_ids {
        s.hub.send(&uid, "group.message", &msg).await;
    }
    Ok(msg)
}

#[derive(sqlx::FromRow)]
struct GroupEditRow {
    author_id: String,
    created_at: i64,
    attachment_id: Option<String>,
    reply_to_id: Option<String>,
    encryption_version: i64,
    e2ee_epoch: Option<i64>,
    sender_device_id: Option<String>,
}

pub async fn edit_group_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((group_id, msg_id)): Path<(String, String)>,
    Json(b): Json<GroupMsgBody>,
) -> ApiResult<Json<GroupMessageOut>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let existing: GroupEditRow = sqlx::query_as(
        "SELECT author_id, created_at, attachment_id, reply_to_id, encryption_version, e2ee_epoch, sender_device_id
         FROM dm_group_messages WHERE id = ? AND group_id = ? AND system_event IS NULL",
    )
    .bind(&msg_id)
    .bind(&group_id)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    if existing.encryption_version != 1 || b.encryption_version != 1 {
        return Err(ApiError::BadRequest("encrypted edits required"));
    }
    if existing.author_id != me {
        return Err(ApiError::Forbidden("you can only edit your own messages"));
    }
    let content = b.content.trim();
    let max_len = if existing.encryption_version > 0 {
        24_000
    } else {
        4000
    };
    if content.is_empty() || content.len() > max_len {
        return Err(ApiError::BadRequest("message size out of range"));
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
        &format!("gdm:{group_id}"),
        existing.encryption_version > 0,
        next_epoch,
        next_dev.as_deref(),
        content,
    )
    .await?;
    sqlx::query(
        "UPDATE dm_group_messages SET content = ?, edited_at = ?, e2ee_epoch = ?, sender_device_id = ? WHERE id = ?",
    )
    .bind(content)
    .bind(edited_at)
    .bind(next_epoch)
    .bind(&next_dev)
    .bind(&msg_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let (author, author_avatar_updated_at): (String, Option<i64>) =
        sqlx::query_as("SELECT username, avatar_updated_at FROM users WHERE id = ?")
            .bind(&me)
            .fetch_one(&s.db)
            .await?;
    let mut att_map =
        crate::uploads::load_message_attachments_map(&s, "group", std::slice::from_ref(&msg_id))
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
        Some(rid) => load_group_reply(&s, &group_id, &rid).await.ok(),
        None => None,
    };
    let mut rx_map = load_group_reactions(&s, std::slice::from_ref(&msg_id), &me).await?;
    let reactions = rx_map.remove(&msg_id).unwrap_or_default();

    let msg = GroupMessageOut {
        id: msg_id,
        group_id: group_id.clone(),
        author_id: existing.author_id,
        author,
        author_avatar_updated_at,
        content: content.to_string(),
        system_event: None,
        created_at: existing.created_at,
        edited_at: Some(edited_at),
        attachment,
        attachments,
        reply_to,
        reactions,
        legacy_plaintext: false,
        encryption_version: existing.encryption_version,
        e2ee_epoch: next_epoch,
        sender_device_id: next_dev,
    };

    for uid in group_member_ids(&s, &group_id).await? {
        s.hub.send(&uid, "group.updated_message", &msg).await;
    }
    Ok(Json(msg))
}

pub async fn delete_group_message(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((group_id, msg_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let (owner_id,): (String,) = sqlx::query_as("SELECT owner_id FROM dm_groups WHERE id = ?")
        .bind(&group_id)
        .fetch_optional(&s.db)
        .await?
        .ok_or(ApiError::NotFound)?;

    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT author_id, attachment_id FROM dm_group_messages WHERE id = ? AND group_id = ?",
    )
    .bind(&msg_id)
    .bind(&group_id)
    .fetch_optional(&s.db)
    .await?;
    let (author_id, att_id) = row.ok_or(ApiError::NotFound)?;
    if author_id != me && owner_id != me {
        return Err(ApiError::Forbidden("you can only delete your own messages"));
    }

    sqlx::query("DELETE FROM dm_group_messages WHERE id = ?")
        .bind(&msg_id)
        .execute(&s.db)
        .await?;
    crate::uploads::cleanup_message_attachments(&s, "group", &msg_id, att_id.as_deref()).await;

    let payload = json!({ "id": msg_id, "group_id": group_id });
    for uid in group_member_ids(&s, &group_id).await? {
        s.hub.send(&uid, "group.deleted_message", &payload).await;
    }
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct GroupReactionBody {
    pub emoji: String,
}

pub async fn toggle_group_reaction(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((group_id, msg_id)): Path<(String, String)>,
    Json(b): Json<GroupReactionBody>,
) -> ApiResult<Json<Value>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let emoji = crate::rich::validate_emoji(&b.emoji)?;
    let exists: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM dm_group_messages WHERE id = ? AND group_id = ?")
            .bind(&msg_id)
            .bind(&group_id)
            .fetch_optional(&s.db)
            .await?;
    if exists.is_none() {
        return Err(ApiError::NotFound);
    }

    let deleted = sqlx::query(
        "DELETE FROM dm_group_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?",
    )
    .bind(&msg_id)
    .bind(&me)
    .bind(&emoji)
    .execute(&s.db)
    .await?;
    let added = if deleted.rows_affected() > 0 {
        false
    } else {
        sqlx::query(
            "INSERT OR IGNORE INTO dm_group_reactions (message_id, user_id, emoji, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(&msg_id)
        .bind(&me)
        .bind(&emoji)
        .bind(now())
        .execute(&s.db)
        .await?;
        true
    };

    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM dm_group_reactions WHERE message_id = ? AND emoji = ?",
    )
    .bind(&msg_id)
    .bind(&emoji)
    .fetch_one(&s.db)
    .await?;

    let payload = json!({
        "group_id": group_id,
        "message_id": msg_id,
        "emoji": emoji,
        "user_id": me,
        "added": added,
        "count": count,
    });
    for uid in group_member_ids(&s, &group_id).await? {
        s.hub.send(&uid, "group.reaction", &payload).await;
    }
    Ok(Json(payload))
}

pub async fn ack_group(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
    body: String,
) -> ApiResult<Json<Value>> {
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    crate::unreads::acknowledge(&s, &me, "group", &group_id, None, &body).await
}

pub async fn group_call_token(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.config.media.require_default()?;
    if !is_group_member(&s, &group_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this group"));
    }
    let (username,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
        .bind(&me)
        .fetch_one(&s.db)
        .await?;
    let room = format!("group-{group_id}");
    let token =
        AccessToken::with_api_key(&s.config.media.default.key, &s.config.media.default.secret)
            .with_identity(&me)
            .with_name(&username)
            .with_grants(VideoGrants {
                room_join: true,
                room: room.clone(),
                can_publish: Some(true),
                can_subscribe: Some(true),
                can_publish_data: Some(true),
                ..Default::default()
            })
            .with_ttl(std::time::Duration::from_secs(90))
            .to_jwt()
            .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(json!({
        "url": s.config.media.default.public_url,
        "token": token,
        "room": room,
    })))
}
