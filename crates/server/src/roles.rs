//! Granular server roles, bitmask permissions (RBAC), and Discord/TeamSpeak voice moderation.
use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    new_id, now,
};

pub const PERM_ADMINISTRATOR: i64 = 1 << 0;
pub const PERM_MANAGE_SERVER: i64 = 1 << 1;
pub const PERM_MANAGE_ROLES: i64 = 1 << 2;
pub const PERM_MANAGE_CHANNELS: i64 = 1 << 3;
pub const PERM_KICK_MEMBERS: i64 = 1 << 4;
pub const PERM_BAN_MEMBERS: i64 = 1 << 5;
pub const PERM_SEND_MESSAGES: i64 = 1 << 6;
pub const PERM_MANAGE_MESSAGES: i64 = 1 << 7;
pub const PERM_VOICE_CONNECT: i64 = 1 << 8;
pub const PERM_VOICE_SPEAK: i64 = 1 << 9;
pub const PERM_VOICE_MUTE_MEMBERS: i64 = 1 << 10;
pub const PERM_VOICE_DEAFEN_MEMBERS: i64 = 1 << 11;
pub const PERM_VOICE_MOVE_MEMBERS: i64 = 1 << 12;
pub const PERM_PRIORITY_SPEAKER: i64 = 1 << 13;
pub const PERM_VIEW_CHANNEL: i64 = 1 << 14;
pub const PERM_USE_SOUNDBOARD: i64 = 1 << 15;
pub const PERM_POKE_MEMBERS: i64 = 1 << 16;
pub const PERM_CREATE_INVITES: i64 = 1 << 17;
pub const PERM_ATTACH_FILES: i64 = 1 << 18;
pub const PERM_ADD_REACTIONS: i64 = 1 << 19;
pub const PERM_CREATE_THREADS: i64 = 1 << 20;
pub const PERM_MENTION_EVERYONE: i64 = 1 << 21;
pub const PERM_VIEW_AUDIT_LOG: i64 = 1 << 22;
pub const PERM_MANAGE_EXPRESSIONS: i64 = 1 << 23;
pub const PERM_MANAGE_WEBHOOKS: i64 = 1 << 24;
pub const PERM_MASQUERADE: i64 = 1 << 25;
pub const PERM_MANAGE_NICKNAMES: i64 = 1 << 26;
pub const PERM_MANAGE_MUSIC: i64 = 1 << 27;

/// 52-bit permission ceiling (fits IEEE-754 `Number.MAX_SAFE_INTEGER` in browsers & 64-bit SQLite `INTEGER`).
pub const PERM_ALL: i64 = 0x000F_FFFF_FFFF_FFFF;
pub const DEFAULT_EVERYONE_PERMS: i64 = PERM_SEND_MESSAGES
    | PERM_VOICE_CONNECT
    | PERM_VOICE_SPEAK
    | PERM_VIEW_CHANNEL
    | PERM_USE_SOUNDBOARD
    | PERM_POKE_MEMBERS
    | PERM_ATTACH_FILES
    | PERM_ADD_REACTIONS
    | PERM_CREATE_THREADS;
pub const DEFAULT_MOD_PERMS: i64 = PERM_MANAGE_MESSAGES
    | PERM_KICK_MEMBERS
    | PERM_VOICE_MUTE_MEMBERS
    | PERM_VOICE_DEAFEN_MEMBERS
    | PERM_VOICE_MOVE_MEMBERS
    | PERM_PRIORITY_SPEAKER
    | PERM_CREATE_INVITES
    | PERM_VIEW_AUDIT_LOG
    | PERM_MENTION_EVERYONE;

#[inline]
pub fn has_perm(perms: i64, required: i64) -> bool {
    (perms & PERM_ADMINISTRATOR) != 0 || (perms & required) == required
}

#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct RoleOut {
    pub id: String,
    pub guild_id: String,
    pub name: String,
    pub color: String,
    pub permissions: i64,
    pub position: i64,
    pub is_default: bool,
    pub hoist: bool,
    pub icon: String,
    pub max_owned_servers: i64,
}

#[derive(sqlx::FromRow)]
struct RoleRow {
    id: String,
    guild_id: String,
    name: String,
    color: String,
    permissions: i64,
    position: i64,
    is_default: i64,
    hoist: i64,
    icon: String,
    max_owned_servers: i64,
}

impl From<RoleRow> for RoleOut {
    fn from(r: RoleRow) -> Self {
        Self {
            id: r.id,
            guild_id: r.guild_id,
            name: r.name,
            color: r.color,
            permissions: r.permissions,
            position: r.position,
            is_default: r.is_default != 0,
            hoist: r.hoist != 0,
            icon: r.icon,
            max_owned_servers: r.max_owned_servers,
        }
    }
}

#[derive(Serialize, Clone)]
pub struct MemberRoleTag {
    pub id: String,
    pub name: String,
    pub color: String,
    pub position: i64,
    pub hoist: bool,
    pub icon: String,
}

#[derive(sqlx::FromRow)]
struct MemberRoleJoinRow {
    user_id: String,
    id: String,
    name: String,
    color: String,
    position: i64,
    permissions: i64,
    hoist: i64,
    icon: String,
}

fn clean_role_icon(raw: &str) -> String {
    raw.trim().chars().take(8).collect()
}

fn valid_color(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
}

pub async fn seed_guild_roles_conn<'e, E>(exec: E, guild_id: &str) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let ts = now();
    let everyone_id = new_id();
    let mod_id = new_id();
    sqlx::query(
        "INSERT INTO guild_roles (id, guild_id, name, color, permissions, position, is_default, created_at)
         VALUES (?1, ?2, '@everyone', '#99aab5', ?3, 0, 1, ?4),
                (?5, ?2, 'Moderator', '#23a55a', ?6, 10, 0, ?4)",
    )
    .bind(&everyone_id)
    .bind(guild_id)
    .bind(DEFAULT_EVERYONE_PERMS)
    .bind(ts)
    .bind(&mod_id)
    .bind(DEFAULT_MOD_PERMS)
    .execute(exec)
    .await?;
    Ok(())
}

/// Ensure any pre-existing guilds created before migration 0006 get default roles.
pub async fn backfill_guild_roles(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let guilds: Vec<(String,)> = sqlx::query_as(
        "SELECT g.id FROM guilds g
         WHERE NOT EXISTS (SELECT 1 FROM guild_roles r WHERE r.guild_id = g.id AND r.is_default = 1)",
    )
    .fetch_all(pool)
    .await?;
    for (gid,) in guilds {
        seed_guild_roles_conn(pool, &gid).await?;
    }
    Ok(())
}

/// Returns `Ok(None)` if not a member, or `Ok(Some(effective_bitmask))`.
pub async fn effective_permissions(
    s: &AppState,
    guild_id: &str,
    user_id: &str,
) -> ApiResult<Option<i64>> {
    let member: Option<(String,)> =
        sqlx::query_as("SELECT role FROM guild_members WHERE guild_id = ? AND user_id = ?")
            .bind(guild_id)
            .bind(user_id)
            .fetch_optional(&s.db)
            .await?;
    let Some((legacy_role,)) = member else {
        return Ok(None);
    };
    if legacy_role == "owner" || legacy_role == "admin" {
        return Ok(Some(PERM_ALL));
    }

    let role_perms: Vec<(i64,)> = sqlx::query_as(
        "SELECT permissions FROM guild_roles WHERE guild_id = ?1 AND is_default = 1
         UNION ALL
         SELECT r.permissions FROM member_roles mr
         JOIN guild_roles r ON r.id = mr.role_id
         WHERE mr.guild_id = ?1 AND mr.user_id = ?2",
    )
    .bind(guild_id)
    .bind(user_id)
    .fetch_all(&s.db)
    .await?;

    let mut mask = 0i64;
    for (p,) in role_perms {
        mask |= p;
    }
    if (mask & PERM_ADMINISTRATOR) != 0 {
        mask = PERM_ALL;
    }
    Ok(Some(mask))
}

pub async fn require_perm(
    s: &AppState,
    guild_id: &str,
    user_id: &str,
    perm: i64,
    msg: &'static str,
) -> ApiResult<i64> {
    let perms = effective_permissions(s, guild_id, user_id)
        .await?
        .ok_or(ApiError::Forbidden("not a member"))?;
    if !has_perm(perms, perm) {
        return Err(ApiError::Forbidden(msg));
    }
    Ok(perms)
}

/// Computes effective permissions inside a specific channel, applying per-channel
/// `@everyone` then role and individual allow/deny overrides on top of guild role permissions.
pub async fn effective_channel_permissions(
    s: &AppState,
    guild_id: &str,
    channel_id: &str,
    user_id: &str,
) -> ApiResult<Option<i64>> {
    let Some(base) = effective_permissions(s, guild_id, user_id).await? else {
        return Ok(None);
    };
    if (base & PERM_ADMINISTRATOR) != 0 {
        return Ok(Some(PERM_ALL));
    }

    // Resolve all three tiers in one read. Within a tier, allow wins over deny.
    let rows: Vec<(i64, i64, i64)> = sqlx::query_as(
        "SELECT CASE WHEN r.is_default = 1 THEN 0 ELSE 1 END, o.allow_perms, o.deny_perms
         FROM channel_overrides o JOIN guild_roles r ON r.id = o.role_id
         WHERE o.channel_id = ?1 AND r.guild_id = ?2 AND (r.is_default = 1 OR EXISTS (
             SELECT 1 FROM member_roles mr WHERE mr.guild_id = ?2 AND mr.user_id = ?3 AND mr.role_id = r.id
         ))
         UNION ALL
         SELECT 2, allow_perms, deny_perms FROM channel_member_overrides
         WHERE channel_id = ?1 AND guild_id = ?2 AND user_id = ?3",
    )
    .bind(channel_id)
    .bind(guild_id)
    .bind(user_id)
    .fetch_all(&s.db)
    .await?;
    let mut tiers = [(0i64, 0i64); 3];
    for (tier, allow, deny) in rows {
        tiers[tier as usize].0 |= allow;
        tiers[tier as usize].1 |= deny;
    }
    let mut mask = base;
    for (allow, deny) in tiers {
        mask = (mask & !deny) | allow;
    }
    Ok(Some(mask))
}

pub async fn require_channel_perm(
    s: &AppState,
    guild_id: &str,
    channel_id: &str,
    user_id: &str,
    perm: i64,
    msg: &'static str,
) -> ApiResult<i64> {
    let perms = effective_channel_permissions(s, guild_id, channel_id, user_id)
        .await?
        .ok_or(ApiError::Forbidden("not a member"))?;
    if !has_perm(perms, perm | PERM_VIEW_CHANNEL) {
        return Err(ApiError::Forbidden(msg));
    }
    Ok(perms)
}

/// Returns `Err(Forbidden)` if the member is currently timed out in this guild.
pub async fn check_not_timed_out(s: &AppState, guild_id: &str, user_id: &str) -> ApiResult<()> {
    let row: Option<(Option<i64>,)> = sqlx::query_as(
        "SELECT timed_out_until FROM guild_members WHERE guild_id = ? AND user_id = ?",
    )
    .bind(guild_id)
    .bind(user_id)
    .fetch_optional(&s.db)
    .await?;
    if let Some((Some(until),)) = row
        && until > now()
    {
        return Err(ApiError::Forbidden(
            "you are temporarily timed out in this server",
        ));
    }
    Ok(())
}

/// Append a server audit log entry (best-effort, never fails the parent request).
pub async fn log_audit(
    s: &AppState,
    guild_id: &str,
    actor_id: &str,
    action: &str,
    target_id: Option<&str>,
    details: &str,
) {
    let _ = sqlx::query(
        "INSERT INTO audit_logs (id, guild_id, actor_id, action, target_id, details, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(guild_id)
    .bind(actor_id)
    .bind(action)
    .bind(target_id)
    .bind(details)
    .bind(now())
    .execute(&s.db)
    .await;
}

pub(crate) async fn hierarchy_rank(
    s: &AppState,
    guild_id: &str,
    user_id: &str,
) -> ApiResult<Option<i64>> {
    let legacy: Option<(String,)> =
        sqlx::query_as("SELECT role FROM guild_members WHERE guild_id = ? AND user_id = ?")
            .bind(guild_id)
            .bind(user_id)
            .fetch_optional(&s.db)
            .await?;
    let Some((role,)) = legacy else {
        return Ok(None);
    };
    if role == "owner" {
        return Ok(Some(i64::MAX));
    }
    if role == "admin" {
        return Ok(Some(1_000_000));
    }
    let top: Option<(Option<i64>,)> = sqlx::query_as(
        "SELECT MAX(r.position) FROM member_roles mr
         JOIN guild_roles r ON r.id = mr.role_id
         WHERE mr.guild_id = ? AND mr.user_id = ?",
    )
    .bind(guild_id)
    .bind(user_id)
    .fetch_optional(&s.db)
    .await?;
    Ok(Some(top.and_then(|(p,)| p).unwrap_or(0)))
}

pub async fn can_act_on(
    s: &AppState,
    guild_id: &str,
    actor: &str,
    target: &str,
) -> ApiResult<bool> {
    if actor == target {
        return Ok(true);
    }
    let Some(actor_rank) = hierarchy_rank(s, guild_id, actor).await? else {
        return Ok(false);
    };
    let Some(target_rank) = hierarchy_rank(s, guild_id, target).await? else {
        return Ok(false);
    };
    if actor_rank == i64::MAX {
        return Ok(true);
    }
    Ok(target_rank < actor_rank)
}

pub async fn load_guild_member_roles(
    s: &AppState,
    guild_id: &str,
    only_user: Option<&str>,
) -> ApiResult<(
    i64,
    HashMap<String, Vec<MemberRoleTag>>,
    HashMap<String, i64>,
)> {
    let default_perms: i64 = sqlx::query_scalar::<_, i64>(
        "SELECT permissions FROM guild_roles WHERE guild_id = ? AND is_default = 1 LIMIT 1",
    )
    .bind(guild_id)
    .fetch_optional(&s.db)
    .await?
    .unwrap_or(DEFAULT_EVERYONE_PERMS);

    let rows: Vec<MemberRoleJoinRow> = sqlx::query_as(
        "SELECT mr.user_id, r.id, r.name, r.color, r.position, r.permissions, r.hoist, r.icon
         FROM member_roles mr
         JOIN guild_roles r ON r.id = mr.role_id
         WHERE mr.guild_id = ? AND (?2 IS NULL OR mr.user_id = ?2)
         ORDER BY r.position DESC, r.created_at ASC",
    )
    .bind(guild_id)
    .bind(only_user)
    .fetch_all(&s.db)
    .await?;

    let mut tags: HashMap<String, Vec<MemberRoleTag>> = HashMap::new();
    let mut extra_perms: HashMap<String, i64> = HashMap::new();
    for r in rows {
        tags.entry(r.user_id.clone())
            .or_default()
            .push(MemberRoleTag {
                id: r.id,
                name: r.name,
                color: r.color,
                position: r.position,
                hoist: r.hoist != 0,
                icon: r.icon,
            });
        *extra_perms.entry(r.user_id).or_insert(0) |= r.permissions;
    }
    Ok((default_perms, tags, extra_perms))
}

pub(crate) struct GuildPermCache {
    members: HashMap<String, String>,
    default_perms: i64,
    role_perms: HashMap<String, i64>,
    member_roles: HashMap<String, Vec<String>>,
    /// channel_id -> (default_allow, default_deny)
    default_overrides: HashMap<String, (i64, i64)>,
    /// (channel_id, role_id) -> (allow, deny)
    role_overrides: HashMap<(String, String), (i64, i64)>,
    /// (channel_id, user_id) -> (allow, deny)
    member_overrides: HashMap<(String, String), (i64, i64)>,
}

impl GuildPermCache {
    pub(crate) async fn load(
        s: &AppState,
        guild_id: &str,
        only_channel: Option<&str>,
    ) -> ApiResult<Self> {
        let member_rows: Vec<(String, String)> =
            sqlx::query_as("SELECT user_id, role FROM guild_members WHERE guild_id = ?")
                .bind(guild_id)
                .fetch_all(&s.db)
                .await?;
        let members: HashMap<String, String> = member_rows.into_iter().collect();

        let role_rows: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT id, permissions, is_default FROM guild_roles WHERE guild_id = ?",
        )
        .bind(guild_id)
        .fetch_all(&s.db)
        .await?;
        let mut default_perms = DEFAULT_EVERYONE_PERMS;
        let mut default_role_id: Option<String> = None;
        let mut role_perms = HashMap::with_capacity(role_rows.len());
        for (id, perms, is_def) in role_rows {
            if is_def != 0 {
                default_perms = perms;
                default_role_id = Some(id.clone());
            }
            role_perms.insert(id, perms);
        }

        let mr_rows: Vec<(String, String)> =
            sqlx::query_as("SELECT user_id, role_id FROM member_roles WHERE guild_id = ?")
                .bind(guild_id)
                .fetch_all(&s.db)
                .await?;
        let mut member_roles: HashMap<String, Vec<String>> = HashMap::new();
        for (uid, rid) in mr_rows {
            member_roles.entry(uid).or_default().push(rid);
        }

        let ov_rows: Vec<(String, String, i64, i64)> = if let Some(cid) = only_channel {
            sqlx::query_as(
                "SELECT o.channel_id, o.role_id, o.allow_perms, o.deny_perms
                 FROM channel_overrides o JOIN guild_roles r ON r.id = o.role_id
                 WHERE o.channel_id = ? AND r.guild_id = ?",
            )
            .bind(cid)
            .bind(guild_id)
            .fetch_all(&s.db)
            .await?
        } else {
            sqlx::query_as(
                "SELECT o.channel_id, o.role_id, o.allow_perms, o.deny_perms
                 FROM channel_overrides o JOIN guild_roles r ON r.id = o.role_id
                 WHERE r.guild_id = ?",
            )
            .bind(guild_id)
            .fetch_all(&s.db)
            .await?
        };
        let mut default_overrides: HashMap<String, (i64, i64)> = HashMap::new();
        let mut role_overrides: HashMap<(String, String), (i64, i64)> = HashMap::new();
        for (cid, rid, allow, deny) in ov_rows {
            if default_role_id.as_deref() == Some(rid.as_str()) {
                let e = default_overrides.entry(cid).or_insert((0, 0));
                e.0 |= allow;
                e.1 |= deny;
            } else {
                let e = role_overrides.entry((cid, rid)).or_insert((0, 0));
                e.0 |= allow;
                e.1 |= deny;
            }
        }

        let mo_rows: Vec<(String, String, i64, i64)> = if let Some(cid) = only_channel {
            sqlx::query_as(
                "SELECT channel_id, user_id, allow_perms, deny_perms
                 FROM channel_member_overrides WHERE channel_id = ? AND guild_id = ?",
            )
            .bind(cid)
            .bind(guild_id)
            .fetch_all(&s.db)
            .await?
        } else {
            sqlx::query_as(
                "SELECT channel_id, user_id, allow_perms, deny_perms
                 FROM channel_member_overrides WHERE guild_id = ?",
            )
            .bind(guild_id)
            .fetch_all(&s.db)
            .await?
        };
        let mut member_overrides: HashMap<(String, String), (i64, i64)> = HashMap::new();
        for (cid, uid, allow, deny) in mo_rows {
            let e = member_overrides.entry((cid, uid)).or_insert((0, 0));
            e.0 |= allow;
            e.1 |= deny;
        }

        Ok(Self {
            members,
            default_perms,
            role_perms,
            member_roles,
            default_overrides,
            role_overrides,
            member_overrides,
        })
    }

    pub(crate) fn member_ids(&self) -> impl Iterator<Item = &str> {
        self.members.keys().map(String::as_str)
    }

    pub(crate) fn guild_perms(&self, user_id: &str) -> Option<i64> {
        let legacy = self.members.get(user_id)?;
        if legacy == "owner" || legacy == "admin" {
            return Some(PERM_ALL);
        }
        let mut mask = self.default_perms;
        if let Some(rids) = self.member_roles.get(user_id) {
            for rid in rids {
                if let Some(&p) = self.role_perms.get(rid) {
                    mask |= p;
                }
            }
        }
        if (mask & PERM_ADMINISTRATOR) != 0 {
            mask = PERM_ALL;
        }
        Some(mask)
    }

    pub(crate) fn channel_perms(&self, user_id: &str, channel_id: &str) -> Option<i64> {
        let base = self.guild_perms(user_id)?;
        if (base & PERM_ADMINISTRATOR) != 0 {
            return Some(PERM_ALL);
        }
        let mut mask = base;
        if let Some(&(allow, deny)) = self.default_overrides.get(channel_id) {
            mask = (mask & !deny) | allow;
        }
        if let Some(rids) = self.member_roles.get(user_id) {
            let mut r_allow = 0i64;
            let mut r_deny = 0i64;
            for rid in rids {
                if let Some(&(a, d)) = self
                    .role_overrides
                    .get(&(channel_id.to_string(), rid.clone()))
                {
                    r_allow |= a;
                    r_deny |= d;
                }
            }
            mask = (mask & !r_deny) | r_allow;
        }
        if let Some(&(allow, deny)) = self
            .member_overrides
            .get(&(channel_id.to_string(), user_id.to_string()))
        {
            mask = (mask & !deny) | allow;
        }
        Some(mask)
    }
}

pub(crate) async fn broadcast_guild_event<T: Serialize>(
    s: &AppState,
    guild_id: &str,
    kind: &str,
    data: &T,
) {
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

/// Broadcast a member-identifying guild event respecting `guilds.hide_members`.
/// When `hide_members = 1`, only members who hold `PERM_MANAGE_SERVER` (plus `subject_uid`, if any) receive it.
pub(crate) async fn broadcast_roster_viewers<T: Serialize>(
    s: &AppState,
    guild_id: &str,
    subject_uid: Option<&str>,
    kind: &str,
    data: &T,
) {
    let hidden: bool = sqlx::query_scalar(
        "SELECT hide_members OR EXISTS(SELECT 1 FROM guild_members
        WHERE guild_id = ?1 AND user_id = ?2 AND hidden) FROM guilds WHERE id = ?1",
    )
    .bind(guild_id)
    .bind(subject_uid)
    .fetch_optional(&s.db)
    .await
    .ok()
    .flatten()
    .unwrap_or(true);
    if !hidden {
        broadcast_guild_event(s, guild_id, kind, data).await;
        return;
    }
    let Ok(cache) = GuildPermCache::load(s, guild_id, None).await else {
        return;
    };
    for uid in cache.member_ids() {
        if !s.hub.is_connected(uid).await {
            continue;
        }
        let is_subject = subject_uid == Some(uid);
        let can_manage = cache
            .guild_perms(uid)
            .is_some_and(|p| has_perm(p, PERM_MANAGE_SERVER));
        if is_subject || can_manage {
            s.hub.send(uid, kind, data).await;
        }
    }
}

pub(crate) async fn connected_channel_viewers(
    s: &AppState,
    guild_id: &str,
    channel_id: &str,
) -> Vec<(String, bool)> {
    let Ok(cache) = GuildPermCache::load(s, guild_id, Some(channel_id)).await else {
        return Vec::new();
    };
    let mut viewers = Vec::new();
    for uid in cache.member_ids() {
        if !s.hub.is_connected(uid).await {
            continue;
        }
        if cache
            .channel_perms(uid, channel_id)
            .is_some_and(|p| has_perm(p, PERM_VIEW_CHANNEL))
        {
            let can_manage = cache
                .guild_perms(uid)
                .is_some_and(|p| has_perm(p, PERM_MANAGE_SERVER));
            viewers.push((uid.to_string(), can_manage));
        }
    }
    viewers
}

pub(crate) async fn broadcast_channel_viewers<T: Serialize>(
    s: &AppState,
    guild_id: &str,
    channel_id: &str,
    kind: &str,
    data: &T,
) {
    for (uid, _) in connected_channel_viewers(s, guild_id, channel_id).await {
        s.hub.send(&uid, kind, data).await;
    }
}

pub(crate) type VisibilitySnapshot = HashMap<String, HashMap<String, i64>>;

pub(crate) async fn snapshot_connected_visibility(
    s: &AppState,
    guild_id: &str,
    only_user: Option<&str>,
) -> VisibilitySnapshot {
    let mut snap = VisibilitySnapshot::new();
    let channel_ids: Vec<(String,)> = sqlx::query_as("SELECT id FROM channels WHERE guild_id = ?")
        .bind(guild_id)
        .fetch_all(&s.db)
        .await
        .unwrap_or_default();
    if channel_ids.is_empty() {
        return snap;
    }
    let Ok(cache) = GuildPermCache::load(s, guild_id, None).await else {
        return snap;
    };

    let targets: Vec<String> = match only_user {
        Some(uid) => {
            if s.hub.is_connected(uid).await {
                vec![uid.to_string()]
            } else {
                Vec::new()
            }
        }
        None => {
            let mut online = Vec::new();
            for uid in cache.member_ids() {
                if s.hub.is_connected(uid).await {
                    online.push(uid.to_string());
                }
            }
            online
        }
    };

    for uid in targets {
        let mut vis = HashMap::new();
        for (cid,) in &channel_ids {
            if let Some(perms) = cache
                .channel_perms(&uid, cid)
                .filter(|p| has_perm(*p, PERM_VIEW_CHANNEL))
            {
                vis.insert(cid.clone(), perms);
            }
        }
        snap.insert(uid, vis);
    }
    snap
}

pub(crate) async fn apply_visibility_diffs(
    s: &AppState,
    guild_id: &str,
    before: VisibilitySnapshot,
) {
    if before.is_empty() {
        return;
    }
    let Ok(channels) = crate::api::load_guild_channels(s, guild_id).await else {
        return;
    };
    let Ok(cache) = GuildPermCache::load(s, guild_id, None).await else {
        return;
    };
    for (uid, old_set) in before {
        if !s.hub.is_connected(&uid).await {
            continue;
        }
        let mut new_set = HashMap::new();
        for ch in &channels {
            let perms = cache.channel_perms(&uid, &ch.id).unwrap_or(0);
            if has_perm(perms, PERM_VIEW_CHANNEL) {
                new_set.insert(ch.id.clone(), perms);
                if !old_set.contains_key(&ch.id) {
                    s.hub.send(&uid, "guild.channel_created", ch).await;
                }
            }
        }
        for (old_cid, old) in old_set {
            if !new_set.contains_key(&old_cid) {
                s.hub
                    .send(
                        &uid,
                        "guild.channel_deleted",
                        json!({ "guild_id": guild_id, "id": old_cid }),
                    )
                    .await;
            }
            // Existing media tokens retain their grants. End a session that lost access.
            let current = new_set.get(&old_cid).copied().unwrap_or(0);
            let lost = old & !current;
            if lost & (PERM_VIEW_CHANNEL | PERM_VOICE_CONNECT | PERM_VOICE_SPEAK) != 0
                && let Some(vs) = s.hub.voice_get(&uid).await
                && vs.guild_id == guild_id
                && vs.channel_id == old_cid
            {
                if let Some(left) = s.hub.voice_leave(&uid, None).await {
                    crate::api::broadcast_voice_state(s, guild_id, &left, false).await;
                }
                crate::media::evict(s, &old_cid, &uid).await;
                s.hub
                    .send(&uid, "voice.kicked", json!({ "guild_id": guild_id }))
                    .await;
            }
        }
    }
}

// ---------- REST handlers: Roles ----------

pub async fn list_roles(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
) -> ApiResult<Json<Vec<RoleOut>>> {
    if effective_permissions(&s, &guild, &me).await?.is_none() {
        return Err(ApiError::Forbidden("not a member"));
    }
    let rows: Vec<RoleRow> = sqlx::query_as(
        "SELECT id, guild_id, name, color, permissions, position, is_default, hoist, icon, max_owned_servers
         FROM guild_roles WHERE guild_id = ?
         ORDER BY is_default ASC, position DESC, created_at ASC",
    )
    .bind(&guild)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows.into_iter().map(RoleOut::from).collect()))
}

#[derive(Deserialize)]
pub struct RoleCreateBody {
    name: String,
    #[serde(default = "default_role_color")]
    color: String,
    #[serde(default)]
    permissions: i64,
    #[serde(default)]
    position: Option<i64>,
    #[serde(default)]
    hoist: bool,
    #[serde(default)]
    icon: String,
    #[serde(default)]
    max_owned_servers: i64,
}

fn default_role_color() -> String {
    "#5865f2".to_string()
}

pub async fn create_role(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<RoleCreateBody>,
) -> ApiResult<Json<RoleOut>> {
    s.action_limiter.check_create(&me)?;
    let actor_perms = require_perm(
        &s,
        &guild,
        &me,
        PERM_MANAGE_ROLES,
        "missing Manage Roles permission",
    )
    .await?;
    let is_admin = has_perm(actor_perms, PERM_ADMINISTRATOR);
    let actor_rank = hierarchy_rank(&s, &guild, &me).await?.unwrap_or(0);

    let inst = crate::governance::load_instance_settings(&s).await?;
    let (role_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM guild_roles WHERE guild_id = ?")
            .bind(&guild)
            .fetch_one(&s.db)
            .await?;
    if role_count >= inst.max_roles_per_guild {
        return Err(ApiError::BadRequest(
            "server has reached the maximum number of roles",
        ));
    }

    let name = b.name.trim();
    if name.is_empty() || name.len() > 32 {
        return Err(ApiError::BadRequest("role name must be 1-32 characters"));
    }
    if !valid_color(&b.color) {
        return Err(ApiError::BadRequest("color must be a #rrggbb hex value"));
    }
    let permissions = b.permissions & PERM_ALL;
    if !is_admin && (permissions & !actor_perms) != 0 {
        return Err(ApiError::Forbidden(
            "cannot grant permissions you do not possess",
        ));
    }

    if b.max_owned_servers != 0 {
        return Err(ApiError::Forbidden(
            "use the admin panel to configure quotas",
        ));
    }
    let max_owned_servers = 0;

    let max_pos: i64 = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT MAX(position) FROM guild_roles WHERE guild_id = ?",
    )
    .bind(&guild)
    .fetch_one(&s.db)
    .await?
    .unwrap_or(0);
    let default_pos = if is_admin {
        max_pos + 1
    } else {
        (actor_rank - 1).max(1)
    };
    let position = b.position.unwrap_or(default_pos).clamp(1, 10_000);
    if !is_admin && position >= actor_rank {
        return Err(ApiError::Forbidden(
            "cannot create a role with equal or higher position than your own",
        ));
    }
    let icon = clean_role_icon(&b.icon);
    let id = new_id();
    sqlx::query(
        "INSERT INTO guild_roles (id, guild_id, name, color, permissions, position, is_default, hoist, icon, max_owned_servers, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&guild)
    .bind(name)
    .bind(&b.color)
    .bind(permissions)
    .bind(position)
    .bind(b.hoist as i64)
    .bind(&icon)
    .bind(max_owned_servers)
    .bind(now())
    .execute(&s.db)
    .await?;

    let role = RoleOut {
        id,
        guild_id: guild.clone(),
        name: name.to_string(),
        color: b.color,
        permissions,
        position,
        is_default: false,
        hoist: b.hoist,
        icon,
        max_owned_servers,
    };
    log_audit(&s, &guild, &me, "role.created", Some(&role.id), &role.name).await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.roles_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(role))
}

#[derive(Deserialize)]
pub struct RoleUpdateBody {
    name: Option<String>,
    color: Option<String>,
    permissions: Option<i64>,
    position: Option<i64>,
    hoist: Option<bool>,
    icon: Option<String>,
    max_owned_servers: Option<i64>,
}

pub async fn update_role(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, role_id)): Path<(String, String)>,
    Json(b): Json<RoleUpdateBody>,
) -> ApiResult<Json<RoleOut>> {
    let actor_perms = require_perm(
        &s,
        &guild,
        &me,
        PERM_MANAGE_ROLES,
        "missing Manage Roles permission",
    )
    .await?;
    let is_admin = has_perm(actor_perms, PERM_ADMINISTRATOR);
    let actor_rank = hierarchy_rank(&s, &guild, &me).await?.unwrap_or(0);

    let existing: RoleRow = sqlx::query_as(
        "SELECT id, guild_id, name, color, permissions, position, is_default, hoist, icon, max_owned_servers
         FROM guild_roles WHERE id = ? AND guild_id = ?",
    )
    .bind(&role_id)
    .bind(&guild)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    if !is_admin && existing.is_default == 0 && existing.position >= actor_rank {
        return Err(ApiError::Forbidden(
            "cannot modify a role with equal or higher position than your own",
        ));
    }

    let name = match b.name {
        Some(ref n) if existing.is_default == 0 => {
            let t = n.trim();
            if t.is_empty() || t.len() > 32 {
                return Err(ApiError::BadRequest("role name must be 1-32 characters"));
            }
            t.to_string()
        }
        _ => existing.name,
    };
    let color = match b.color {
        Some(ref c) => {
            if !valid_color(c) {
                return Err(ApiError::BadRequest("color must be a #rrggbb hex value"));
            }
            c.clone()
        }
        None => existing.color,
    };
    let permissions = b
        .permissions
        .map(|p| p & PERM_ALL)
        .unwrap_or(existing.permissions);
    if !is_admin {
        let newly_granted = permissions & !existing.permissions;
        if (newly_granted & !actor_perms) != 0 {
            return Err(ApiError::Forbidden(
                "cannot grant permissions you do not possess",
            ));
        }
    }
    let position = if existing.is_default != 0 {
        0
    } else {
        let p = b.position.unwrap_or(existing.position).clamp(1, 10_000);
        if !is_admin && p >= actor_rank {
            return Err(ApiError::Forbidden(
                "cannot move a role to or above your own highest role",
            ));
        }
        p
    };
    let hoist = if existing.is_default != 0 {
        false
    } else {
        b.hoist.unwrap_or(existing.hoist != 0)
    };
    let icon = if existing.is_default != 0 {
        String::new()
    } else {
        b.icon
            .as_deref()
            .map(clean_role_icon)
            .unwrap_or(existing.icon)
    };
    if b.max_owned_servers
        .is_some_and(|q| q != existing.max_owned_servers)
    {
        return Err(ApiError::Forbidden(
            "use the admin panel to configure quotas",
        ));
    }
    let max_owned_servers = existing.max_owned_servers;

    let before_vis = snapshot_connected_visibility(&s, &guild, None).await;
    sqlx::query(
        "UPDATE guild_roles SET name = ?, color = ?, permissions = ?, position = ?, hoist = ?, icon = ? WHERE id = ?",
    )
    .bind(&name)
    .bind(&color)
    .bind(permissions)
    .bind(position)
    .bind(hoist as i64)
    .bind(&icon)
    .bind(&role_id)
    .execute(&s.db)
    .await?;
    apply_visibility_diffs(&s, &guild, before_vis).await;

    let out = RoleOut {
        id: role_id,
        guild_id: guild.clone(),
        name,
        color,
        permissions,
        position,
        is_default: existing.is_default != 0,
        hoist,
        icon,
        max_owned_servers,
    };
    log_audit(&s, &guild, &me, "role.updated", Some(&out.id), &out.name).await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.roles_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct ReorderRolesBody {
    /// Custom role IDs ordered from highest priority (top) to lowest (bottom).
    pub ids: Vec<String>,
}

pub async fn reorder_roles(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild): Path<String>,
    Json(b): Json<ReorderRolesBody>,
) -> ApiResult<Json<Vec<RoleOut>>> {
    let actor_perms = require_perm(
        &s,
        &guild,
        &me,
        PERM_MANAGE_ROLES,
        "missing Manage Roles permission",
    )
    .await?;
    let is_admin = has_perm(actor_perms, PERM_ADMINISTRATOR);
    let actor_rank = hierarchy_rank(&s, &guild, &me).await?.unwrap_or(0);
    if b.ids.is_empty() || b.ids.len() > 150 {
        return Err(ApiError::BadRequest("invalid role reorder payload"));
    }

    let existing: Vec<(String, i64)> = sqlx::query_as(
        "SELECT id, position FROM guild_roles WHERE guild_id = ? AND is_default = 0
         ORDER BY position DESC, created_at ASC",
    )
    .bind(&guild)
    .fetch_all(&s.db)
    .await?;

    let pos_map: HashMap<&str, i64> = existing
        .iter()
        .map(|(id, pos)| (id.as_str(), *pos))
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut ordered: Vec<String> = Vec::with_capacity(b.ids.len());
    for id in &b.ids {
        if !pos_map.contains_key(id.as_str()) {
            return Err(ApiError::BadRequest(
                "role not found or cannot reorder @everyone",
            ));
        }
        if seen.insert(id.clone()) {
            ordered.push(id.clone());
        }
    }
    // Append any custom roles omitted by caller in their existing relative order.
    for (id, _) in &existing {
        if seen.insert(id.clone()) {
            ordered.push(id.clone());
        }
    }

    if !is_admin {
        // Locked roles (position >= actor_rank) must remain untouched at the top in their original slots.
        let locked_count = existing
            .iter()
            .take_while(|(_, pos)| *pos >= actor_rank)
            .count();
        for i in 0..locked_count {
            if ordered.get(i) != existing.get(i).map(|(id, _)| id) {
                return Err(ApiError::Forbidden(
                    "cannot reorder roles at or above your highest role",
                ));
            }
        }
        // Also ensure no lower-ranked role was somehow listed as locked or any locked role moved below.
        for id in &ordered[locked_count..] {
            if pos_map.get(id.as_str()).copied().unwrap_or(0) >= actor_rank {
                return Err(ApiError::Forbidden(
                    "cannot reorder roles at or above your highest role",
                ));
            }
        }
        let movable = &ordered[locked_count..];
        let max_pos = actor_rank.saturating_sub(1);
        let mut tx = s.db.begin().await?;
        for (idx, rid) in movable.iter().enumerate() {
            let new_pos = (max_pos - idx as i64).max(1);
            sqlx::query("UPDATE guild_roles SET position = ? WHERE id = ? AND guild_id = ?")
                .bind(new_pos)
                .bind(rid)
                .bind(&guild)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    } else {
        let total = ordered.len() as i64;
        let mut tx = s.db.begin().await?;
        for (idx, rid) in ordered.iter().enumerate() {
            let new_pos = ((total - idx as i64) * 10).max(1);
            sqlx::query("UPDATE guild_roles SET position = ? WHERE id = ? AND guild_id = ?")
                .bind(new_pos)
                .bind(rid)
                .bind(&guild)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    }

    log_audit(
        &s,
        &guild,
        &me,
        "roles.reordered",
        None,
        &format!("{} roles", ordered.len()),
    )
    .await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.roles_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    let rows: Vec<RoleRow> = sqlx::query_as(
        "SELECT id, guild_id, name, color, permissions, position, is_default, hoist, icon, max_owned_servers
         FROM guild_roles WHERE guild_id = ?
         ORDER BY is_default ASC, position DESC, created_at ASC",
    )
    .bind(&guild)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows.into_iter().map(RoleOut::from).collect()))
}

pub async fn delete_role(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, role_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let actor_perms = require_perm(
        &s,
        &guild,
        &me,
        PERM_MANAGE_ROLES,
        "missing Manage Roles permission",
    )
    .await?;
    let is_admin = has_perm(actor_perms, PERM_ADMINISTRATOR);
    let actor_rank = hierarchy_rank(&s, &guild, &me).await?.unwrap_or(0);
    let row: Option<(i64, String, i64)> = sqlx::query_as(
        "SELECT is_default, name, position FROM guild_roles WHERE id = ? AND guild_id = ?",
    )
    .bind(&role_id)
    .bind(&guild)
    .fetch_optional(&s.db)
    .await?;
    let (is_default, rname, pos) = row.ok_or(ApiError::NotFound)?;
    if is_default != 0 {
        return Err(ApiError::BadRequest("cannot delete the @everyone role"));
    }
    if !is_admin && pos >= actor_rank {
        return Err(ApiError::Forbidden(
            "cannot delete a role with equal or higher position than your own",
        ));
    }
    let before_vis = snapshot_connected_visibility(&s, &guild, None).await;
    sqlx::query("DELETE FROM guild_roles WHERE id = ?")
        .bind(&role_id)
        .execute(&s.db)
        .await?;
    apply_visibility_diffs(&s, &guild, before_vis).await;
    log_audit(&s, &guild, &me, "role.deleted", Some(&role_id), &rname).await;
    broadcast_guild_event(
        &s,
        &guild,
        "guild.roles_updated",
        &json!({ "guild_id": guild }),
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct AssignRolesBody {
    role_ids: Vec<String>,
}

pub async fn assign_member_roles(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, target)): Path<(String, String)>,
    Json(b): Json<AssignRolesBody>,
) -> ApiResult<Json<Value>> {
    let actor_perms = require_perm(
        &s,
        &guild,
        &me,
        PERM_MANAGE_ROLES,
        "missing Manage Roles permission",
    )
    .await?;
    let is_admin = has_perm(actor_perms, PERM_ADMINISTRATOR);
    let actor_rank = hierarchy_rank(&s, &guild, &me).await?.unwrap_or(0);
    let exists: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM guild_members WHERE guild_id = ? AND user_id = ?")
            .bind(&guild)
            .bind(&target)
            .fetch_optional(&s.db)
            .await?;
    if exists.is_none() {
        return Err(ApiError::NotFound);
    }
    if !can_act_on(&s, &guild, &me, &target).await? {
        return Err(ApiError::Forbidden(
            "cannot modify roles for a member with equal or higher role",
        ));
    }

    // Validate all requested role IDs belong to this guild, are non-default, obey hierarchy, and do not escalate permissions.
    let valid_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT id, position, permissions FROM guild_roles WHERE guild_id = ? AND is_default = 0",
    )
    .bind(&guild)
    .fetch_all(&s.db)
    .await?;
    let role_map: HashMap<&str, (i64, i64)> = valid_rows
        .iter()
        .map(|(id, pos, perms)| (id.as_str(), (*pos, *perms)))
        .collect();
    let existing_target_roles: Vec<(String,)> =
        sqlx::query_as("SELECT role_id FROM member_roles WHERE guild_id = ? AND user_id = ?")
            .bind(&guild)
            .bind(&target)
            .fetch_all(&s.db)
            .await?;
    let existing_set: std::collections::HashSet<&str> = existing_target_roles
        .iter()
        .map(|(r,)| r.as_str())
        .collect();
    for rid in &b.role_ids {
        let Some(&(pos, rperms)) = role_map.get(rid.as_str()) else {
            return Err(ApiError::BadRequest("unknown role id for this server"));
        };
        if !is_admin {
            if pos >= actor_rank {
                return Err(ApiError::Forbidden(
                    "cannot assign a role with equal or higher position than your own",
                ));
            }
            if !existing_set.contains(rid.as_str()) && (rperms & !actor_perms) != 0 {
                return Err(ApiError::Forbidden(
                    "cannot assign a role granting permissions you do not hold",
                ));
            }
        }
    }

    let before_vis = snapshot_connected_visibility(&s, &guild, Some(&target)).await;
    let mut tx = s.db.begin().await?;
    sqlx::query("DELETE FROM member_roles WHERE guild_id = ? AND user_id = ?")
        .bind(&guild)
        .bind(&target)
        .execute(&mut *tx)
        .await?;
    for rid in &b.role_ids {
        sqlx::query(
            "INSERT OR IGNORE INTO member_roles (guild_id, user_id, role_id) VALUES (?, ?, ?)",
        )
        .bind(&guild)
        .bind(&target)
        .bind(rid)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    apply_visibility_diffs(&s, &guild, before_vis).await;

    // Sync live priority speaker flag if target is currently in voice in this guild.
    if let Some(perms) = effective_permissions(&s, &guild, &target).await? {
        let prio = has_perm(perms, PERM_PRIORITY_SPEAKER);
        if let Some(updated) = s
            .hub
            .voice_update(&target, |vs| {
                if vs.guild_id == guild {
                    vs.priority = prio;
                }
            })
            .await
            && updated.guild_id == guild
        {
            crate::api::broadcast_voice_state(&s, &guild, &updated, true).await;
        }
    }

    log_audit(
        &s,
        &guild,
        &me,
        "member.roles_updated",
        Some(&target),
        &format!("{} custom role(s)", b.role_ids.len()),
    )
    .await;
    broadcast_roster_viewers(
        &s,
        &guild,
        Some(&target),
        "guild.roles_updated",
        &json!({ "guild_id": guild, "user_id": target }),
    )
    .await;
    Ok(Json(json!({ "role_ids": b.role_ids })))
}

// ---------- Voice Moderation (Server Mute, Server Deafen, Move, Disconnect) ----------

#[derive(Deserialize)]
pub struct VoiceModBody {
    server_muted: Option<bool>,
    server_deafened: Option<bool>,
    #[serde(default)]
    disconnect: bool,
    move_channel_id: Option<String>,
}

pub async fn moderate_voice(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild, target)): Path<(String, String)>,
    Json(b): Json<VoiceModBody>,
) -> ApiResult<Json<Value>> {
    let perms = effective_permissions(&s, &guild, &me)
        .await?
        .ok_or(ApiError::Forbidden("not a member"))?;

    let member: Option<(i64, i64)> = sqlx::query_as(
        "SELECT server_muted, server_deafened FROM guild_members WHERE guild_id = ? AND user_id = ?",
    )
    .bind(&guild)
    .bind(&target)
    .fetch_optional(&s.db)
    .await?;
    let (mut srv_muted, mut srv_deafened) = member.ok_or(ApiError::NotFound)?;

    if !can_act_on(&s, &guild, &me, &target).await? {
        return Err(ApiError::Forbidden(
            "cannot moderate a member with equal or higher role",
        ));
    }

    if let Some(m) = b.server_muted {
        if !has_perm(perms, PERM_VOICE_MUTE_MEMBERS) {
            return Err(ApiError::Forbidden("missing Mute Members permission"));
        }
        srv_muted = m as i64;
    }
    if let Some(d) = b.server_deafened {
        if !has_perm(perms, PERM_VOICE_DEAFEN_MEMBERS) {
            return Err(ApiError::Forbidden("missing Deafen Members permission"));
        }
        srv_deafened = d as i64;
    }
    if (b.disconnect || b.move_channel_id.is_some()) && !has_perm(perms, PERM_VOICE_MOVE_MEMBERS) {
        return Err(ApiError::Forbidden("missing Move Members permission"));
    }

    if b.server_muted.is_some() || b.server_deafened.is_some() {
        sqlx::query(
            "UPDATE guild_members SET server_muted = ?, server_deafened = ? WHERE guild_id = ? AND user_id = ?",
        )
        .bind(srv_muted)
        .bind(srv_deafened)
        .bind(&guild)
        .bind(&target)
        .execute(&s.db)
        .await?;

        let sm = srv_muted != 0;
        let sd = srv_deafened != 0;
        if let Some(vs) = s
            .hub
            .voice_update(&target, |v| {
                if v.guild_id == guild {
                    v.server_muted = sm;
                    v.server_deafened = sd;
                }
            })
            .await
            && vs.guild_id == guild
        {
            crate::api::broadcast_voice_state(&s, &guild, &vs, true).await;
            if sm || sd {
                let (backend, room) = crate::media::current(&s, &vs.channel_id).await?;
                crate::livekit::mute_participant_audio(&backend, &room, &target, true).await;
            }
        }
        s.hub
            .send(
                &target,
                "voice.enforced",
                json!({
                    "guild_id": guild,
                    "server_muted": sm,
                    "server_deafened": sd,
                }),
            )
            .await;
        broadcast_roster_viewers(
            &s,
            &guild,
            Some(&target),
            "guild.voice_mod",
            &json!({ "guild_id": guild, "user_id": target, "server_muted": sm, "server_deafened": sd }),
        )
        .await;
        log_audit(
            &s,
            &guild,
            &me,
            "voice.moderate",
            Some(&target),
            &format!("server_muted={sm}, server_deafened={sd}"),
        )
        .await;
    }

    if b.disconnect {
        if let Some(cur) = s.hub.voice_get(&target).await
            && cur.guild_id == guild
        {
            if let Some(old) = s.hub.voice_leave(&target, None).await {
                crate::api::broadcast_voice_state(&s, &guild, &old, false).await;
            }
            crate::media::evict(&s, &cur.channel_id, &target).await;
        }
        s.hub
            .send(
                &target,
                "voice.kicked",
                json!({ "guild_id": guild, "by": me }),
            )
            .await;
        log_audit(
            &s,
            &guild,
            &me,
            "voice.disconnect",
            Some(&target),
            "disconnected from voice",
        )
        .await;
    } else if let Some(ref dest_id) = b.move_channel_id {
        let dest: Option<(String, String)> =
            sqlx::query_as("SELECT name, kind FROM channels WHERE id = ? AND guild_id = ?")
                .bind(dest_id)
                .bind(&guild)
                .fetch_optional(&s.db)
                .await?;
        let (dest_name, kind) = dest.ok_or(ApiError::NotFound)?;
        if kind != "voice" {
            return Err(ApiError::BadRequest("destination must be a voice channel"));
        }
        require_channel_perm(
            &s,
            &guild,
            dest_id,
            &me,
            PERM_VIEW_CHANNEL,
            "cannot view destination channel",
        )
        .await?;
        s.hub
            .send(
                &target,
                "voice.moved",
                json!({ "guild_id": guild, "channel_id": dest_id, "channel_name": dest_name, "by": me }),
            )
            .await;
        log_audit(
            &s,
            &guild,
            &me,
            "voice.move",
            Some(&target),
            &format!("moved to {dest_name}"),
        )
        .await;
    }

    Ok(Json(json!({
        "server_muted": srv_muted != 0,
        "server_deafened": srv_deafened != 0,
        "disconnected": b.disconnect,
        "moved_to": b.move_channel_id,
    })))
}
