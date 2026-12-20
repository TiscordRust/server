//! Separate panel sessions with RBAC and optional TOTP 2FA. No chat JWT or bot
//! credential can be used here. Restarting the process drops every session.
use crate::{
    AppState,
    auth::{ClientIp, sha256_hex, verify_password},
    error::{ApiError, ApiResult},
    governance, media, new_id, node_info, now, operations, totp,
};
use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{header, request::Parts},
    response::{Html, Redirect},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{SqliteConnection, SqlitePool};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(crate::operations::routes())
        .route("/admin", get(async || Redirect::temporary("/admin/")))
        .route("/admin/", get(async || (
            [
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            Html(include_str!("../../../apps/admin/index.html"))
        )))
        .route("/admin/app.js", get(async || (
            [
                (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            include_str!("../../../apps/admin/app.js")
        )))
        .route("/admin/style.css", get(async || (
            [
                (header::CONTENT_TYPE, "text/css; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            include_str!("../../../apps/admin/style.css")
        )))
        .route("/api/admin/session", post(login).delete(logout))
        .route("/api/admin/sessions", get(list_sessions).delete(revoke_other_sessions))
        .route("/api/admin/2fa", get(totp_status))
        .route("/api/admin/2fa/setup", post(totp_setup))
        .route("/api/admin/2fa/enable", post(totp_enable))
        .route("/api/admin/2fa/disable", post(totp_disable))
        .route("/api/admin/members", get(list_members).post(grant_member))
        .route("/api/admin/members/{id}/revoke", post(revoke_member))
        .route("/api/admin/members/{id}/reset-2fa", post(reset_member_totp))
        .route("/api/admin/overview", get(overview))
        .route("/api/admin/policy", put(governance::update_instance_policy))
        .route("/api/admin/policy/preview", post(policy_preview))
        .route("/api/admin/instance-owner", post(transfer_instance_owner))
        .route("/api/admin/users/quota", get(user_quota_lookup))
        .route("/api/admin/node", axum::routing::patch(node_info::update_node_info))
        .route("/api/admin/roles/{id}/quota", put(quota))
        .route("/api/admin/channels/{id}/regions", put(regions))
        .route("/api/admin/channels/{id}/route-preview", get(route_preview))
        .route("/api/admin/hybrid", get(hybrid_status))
        .route("/api/admin/hybrid/devices", post(hybrid_grant))
        .route("/api/admin/hybrid/devices/{id}/revoke", post(hybrid_revoke))
        .route("/api/admin/budgets", get(list_budgets))
        .route("/api/admin/budgets/{backend}", put(update_budget))
        .route("/api/admin/recovery", get(list_recovery).post(record_recovery))
        .route("/api/admin/alerts", get(get_alerts))
        .route("/api/admin/events", get(search_events))
        .route("/api/admin/system", get(get_system_info))
        .route("/api/admin/config", get(list_runtime_config).put(update_runtime_config))
        .route("/api/admin/voice/nodes", get(media::list_nodes))
        .route("/api/admin/voice/nodes/{id}", put(media::save_node).delete(media::delete_node))
        .route("/api/admin/voice/nodes/{id}/check", post(media::check_node))
        .route("/api/admin/voice/check", post(check_voice))
        .route("/api/admin/config/env-export", post(export_runtime_env))
        .route("/api/admin/config/{key}", axum::routing::delete(reset_runtime_config))
        .route("/api/admin/music", get(music_overview))
        .route("/api/admin/music/guilds/{id}", get(music_get_guild).patch(music_patch_guild))
        .route("/api/admin/music/guilds/{id}/control", post(music_control_guild))
        .route("/api/admin/music/guilds/{id}/app", axum::routing::patch(music_toggle_app))
        .layer(axum::middleware::map_response(async |mut res: axum::response::Response| {
            res.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            res
        }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Owner,
    PolicyAdmin,
    Operator,
    Auditor,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::PolicyAdmin => "policy_admin",
            Self::Operator => "operator",
            Self::Auditor => "auditor",
        }
    }

    fn from_db(s: &str) -> Option<Self> {
        match s {
            "policy_admin" => Some(Self::PolicyAdmin),
            "operator" => Some(Self::Operator),
            "auditor" => Some(Self::Auditor),
            _ => None,
        }
    }

    pub fn can_manage_policy(self) -> bool {
        matches!(self, Self::Owner | Self::PolicyAdmin)
    }

    pub fn can_manage_hub(self) -> bool {
        matches!(self, Self::Owner | Self::PolicyAdmin)
    }

    pub fn can_manage_voice_regions(self) -> bool {
        matches!(self, Self::Owner | Self::Operator)
    }
}

#[derive(Clone)]
struct Session {
    user: String,
    username: String,
    version: i64,
    created: i64,
    expires: i64,
}
const MAX_ADMIN_SESSIONS_GLOBAL: usize = 1024;
const MAX_ADMIN_SESSIONS_PER_USER: usize = 16;

#[derive(Clone, Default)]
pub struct Sessions(Arc<Mutex<HashMap<String, Session>>>);

impl Sessions {
    pub fn revoke_user(&self, user_id: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| v.user != user_id);
    }
}

fn totp_wrap_secret(config: &crate::config::Config) -> &str {
    config.totp_key.as_deref().unwrap_or(&config.jwt_secret)
}

fn dummy_argon2_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        use argon2::{Argon2, password_hash::PasswordHasher};
        Argon2::default()
            .hash_password(b"tiscord-timing-dummy-secret")
            .map(|h| h.to_string())
            .unwrap_or_default()
    })
}

pub struct PanelUser {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub allowed_hosts: Vec<String>,
    digest: String,
}

impl PanelUser {
    pub fn can_operate_host(&self, host_id: &str) -> bool {
        match self.role {
            Role::Owner => true,
            Role::Operator => {
                self.allowed_hosts.is_empty() || self.allowed_hosts.iter().any(|h| h == host_id)
            }
            _ => false,
        }
    }
}

impl AsRef<str> for PanelUser {
    fn as_ref(&self) -> &str {
        &self.id
    }
}

pub struct Owner {
    pub id: String,
    #[allow(dead_code)]
    digest: String,
}

impl AsRef<str> for Owner {
    fn as_ref(&self) -> &str {
        &self.id
    }
}

async fn resolve_panel_role(
    db: &SqlitePool,
    user_id: &str,
) -> ApiResult<Option<(Role, Vec<String>)>> {
    let owner_id: Option<String> =
        sqlx::query_scalar("SELECT instance_owner_id FROM app_settings WHERE id=1")
            .fetch_one(db)
            .await?;
    if owner_id.as_deref() == Some(user_id) {
        return Ok(Some((Role::Owner, Vec::new())));
    }
    let member: Option<(String, String)> =
        sqlx::query_as("SELECT role, allowed_hosts FROM admin_members WHERE user_id=?")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    if let Some((role_str, hosts_json)) = member
        && let Some(role) = Role::from_db(&role_str)
    {
        let hosts: Vec<String> = serde_json::from_str(&hosts_json).unwrap_or_default();
        return Ok(Some((role, hosts)));
    }
    Ok(None)
}

impl FromRequestParts<AppState> for PanelUser {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, s: &AppState) -> ApiResult<Self> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer admin_"))
            .ok_or(ApiError::Unauthorized)?;
        let digest = sha256_hex(token);
        let session = s
            .admin_sessions
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&digest)
            .cloned()
            .filter(|v| v.expires > now())
            .ok_or(ApiError::Unauthorized)?;
        let valid_user: Option<(String, String)> = sqlx::query_as(
            "SELECT id, username FROM users WHERE id=? AND session_version=? AND is_bot=0",
        )
        .bind(&session.user)
        .bind(session.version)
        .fetch_optional(&s.db)
        .await?;
        let Some((id, username)) = valid_user else {
            return Err(ApiError::Unauthorized);
        };
        let Some((role, allowed_hosts)) = resolve_panel_role(&s.db, &id).await? else {
            return Err(ApiError::Unauthorized);
        };
        Ok(Self {
            id,
            username,
            role,
            allowed_hosts,
            digest,
        })
    }
}

impl FromRequestParts<AppState> for Owner {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, s: &AppState) -> ApiResult<Self> {
        let user = PanelUser::from_request_parts(parts, s).await?;
        if user.role != Role::Owner {
            return Err(ApiError::Forbidden("installation owner role required"));
        }
        Ok(Self {
            id: user.id,
            digest: user.digest,
        })
    }
}

pub async fn issue_code(db: &SqlitePool) -> Result<String, sqlx::Error> {
    let code = new_id();
    sqlx::query_scalar::<_, String>(
        "INSERT OR REPLACE INTO admin_codes (owner_id,digest,version,expires)
        SELECT u.id,?,u.session_version,? FROM users u JOIN app_settings a ON a.instance_owner_id=u.id
        WHERE a.id=1 AND u.is_bot=0 RETURNING owner_id",
    )
    .bind(sha256_hex(&code))
    .bind(now() + 300)
    .fetch_one(db)
    .await?;
    Ok(code)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Login {
    Password {
        username: String,
        password: String,
        #[serde(default)]
        totp: Option<String>,
    },
    Code {
        code: String,
    },
}
async fn login(
    State(s): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(input): Json<Login>,
) -> ApiResult<Json<Value>> {
    s.auth_limiter.check(&format!("admin:{ip}"))?;
    let (user_id, username, version, role, used_console_code) = match input {
        Login::Password {
            username,
            password,
            totp: totp_code,
        } if password.len() <= 128 && !password.is_empty() => {
            s.auth_limiter.check(&format!(
                "admin:user:{}",
                username.trim().to_ascii_lowercase()
            ))?;
            let row: Option<(String, String, i64, String)> = sqlx::query_as(
                "SELECT id, username, session_version, password_hash FROM users WHERE username=? AND is_bot=0",
            )
            .bind(&username)
            .fetch_optional(&s.db)
            .await?;
            let Some((id, uname, version, hash)) = row else {
                let _ = verify_password(password, dummy_argon2_hash().to_string()).await;
                return Err(ApiError::Unauthorized);
            };
            let Some((role, _)) = resolve_panel_role(&s.db, &id).await? else {
                let _ = verify_password(password, dummy_argon2_hash().to_string()).await;
                return Err(ApiError::Unauthorized);
            };
            if !verify_password(password, hash).await {
                return Err(ApiError::Unauthorized);
            }
            // Verify TOTP if enabled on this panel account.
            let totp_row: Option<(String, String, i64)> = sqlx::query_as(
                "SELECT secret_ct, secret_nonce, last_step FROM admin_totp WHERE user_id=? AND enabled=1",
            )
            .bind(&id)
            .fetch_optional(&s.db)
            .await?;
            if let Some((ct, nonce, last_step)) = totp_row {
                let Some(code_str) = totp_code
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                else {
                    return Err(ApiError::Forbidden("totp_required"));
                };
                s.auth_limiter.check(&format!("admin:totp:{id}"))?;
                let secret = totp::open_secret(totp_wrap_secret(&s.config), &id, &ct, &nonce)
                    .map_err(|_| ApiError::Internal("totp decrypt failed".into()))?;
                let Some(step) = totp::verify_code(&secret, code_str, now(), last_step) else {
                    return Err(ApiError::Unauthorized);
                };
                let updated = sqlx::query(
                    "UPDATE admin_totp SET last_step=?, updated_at=? WHERE user_id=? AND enabled=1 AND last_step<?",
                )
                .bind(step)
                .bind(now())
                .bind(&id)
                .bind(step)
                .execute(&s.db)
                .await?;
                if updated.rows_affected() != 1 {
                    return Err(ApiError::Unauthorized);
                }
            }
            (id, uname, version, role, false)
        }
        Login::Code { code } => {
            let (id, version): (String, i64) = sqlx::query_as(
                "DELETE FROM admin_codes WHERE digest=? AND expires>? AND owner_id=(
                SELECT u.id FROM users u JOIN app_settings a ON u.id=a.instance_owner_id
                WHERE a.id=1 AND u.session_version=admin_codes.version AND u.is_bot=0) RETURNING owner_id,version",
            )
            .bind(sha256_hex(code.trim()))
            .bind(now())
            .fetch_optional(&s.db)
            .await?
            .ok_or(ApiError::Unauthorized)?;
            let uname: String = sqlx::query_scalar("SELECT username FROM users WHERE id=?")
                .bind(&id)
                .fetch_one(&s.db)
                .await?;
            (id, uname, version, Role::Owner, true)
        }
        _ => return Err(ApiError::Unauthorized),
    };
    let totp_enabled: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM admin_totp WHERE user_id=? AND enabled=1)")
            .bind(&user_id)
            .fetch_one(&s.db)
            .await?;
    let token = new_id();
    let created = now();
    let expires = created + 1800;
    let mut sessions = s.admin_sessions.0.lock().unwrap_or_else(|e| e.into_inner());
    sessions.retain(|_, v| v.expires > created);
    // Cap per-user and global active sessions, evicting the oldest entries.
    while sessions.values().filter(|v| v.user == user_id).count() >= MAX_ADMIN_SESSIONS_PER_USER {
        let oldest = sessions
            .iter()
            .filter(|(_, v)| v.user == user_id)
            .min_by_key(|(_, v)| v.created)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                sessions.remove(&k);
            }
            None => break,
        }
    }
    while sessions.len() >= MAX_ADMIN_SESSIONS_GLOBAL {
        let oldest = sessions
            .iter()
            .min_by_key(|(_, v)| v.created)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                sessions.remove(&k);
            }
            None => break,
        }
    }
    sessions.insert(
        sha256_hex(&token),
        Session {
            user: user_id,
            username,
            version,
            created,
            expires,
        },
    );
    Ok(Json(json!({
        "token": format!("admin_{token}"),
        "expires": expires,
        "role": role.as_str(),
        "totp_enabled": totp_enabled,
        "recovery": used_console_code,
    })))
}

async fn logout(State(s): State<AppState>, user: PanelUser) -> Json<Value> {
    s.admin_sessions
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&user.digest);
    Json(json!({"ok":true}))
}

pub async fn record(
    conn: &mut SqliteConnection,
    actor: impl AsRef<str>,
    action: &str,
    target: &str,
    details: Value,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO admin_events(at,actor,action,target,details) VALUES (?,?,?,?,?)")
        .bind(now())
        .bind(actor.as_ref())
        .bind(action)
        .bind(target)
        .bind(details.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

pub fn hub_locked() -> bool {
    std::env::var("TISCORD_PRIMARY_GUILD").is_ok_and(|v| !v.trim().is_empty())
}

pub fn owner_locked() -> bool {
    std::env::var("TISCORD_INSTANCE_OWNER").is_ok_and(|v| !v.trim().is_empty())
}

async fn overview(State(s): State<AppState>, me: PanelUser) -> ApiResult<Json<Value>> {
    let settings = governance::load_instance_settings(&s).await?;
    let hub = match &settings.primary_guild_id {
        Some(id) => {
            let mut g = crate::api::fetch_guild(&s, id).await?;
            if !me.role.can_manage_hub() {
                g.invite_code.clear();
            }
            Some(g)
        }
        None => None,
    };
    let node = node_info::load_node_info(&s).await?;
    let guilds: Vec<(String, String)> =
        sqlx::query_as("SELECT id,name FROM guilds ORDER BY name,id")
            .fetch_all(&s.db)
            .await?;
    let roles: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT id,name,max_owned_servers FROM guild_roles WHERE guild_id=? ORDER BY position DESC",
    )
    .bind(&settings.primary_guild_id)
    .fetch_all(&s.db)
    .await?;
    let voice_channels: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT c.id,g.name,c.name FROM channels c JOIN guilds g ON g.id=c.guild_id
         WHERE c.kind='voice' ORDER BY g.name,c.name",
    )
    .fetch_all(&s.db)
    .await?;
    let enabled: Vec<(String, String)> =
        sqlx::query_as("SELECT channel_id,backend_id FROM voice_channel_backends")
            .fetch_all(&s.db)
            .await?;
    let mut by_channel: HashMap<String, Vec<String>> = HashMap::new();
    for (channel, backend) in enabled {
        by_channel.entry(channel).or_default().push(backend);
    }
    let restricted: std::collections::HashSet<String> =
        sqlx::query_scalar::<_, String>("SELECT channel_id FROM voice_regional_only")
            .fetch_all(&s.db)
            .await?
            .into_iter()
            .collect();
    let routes: Vec<_> = voice_channels
        .iter()
        .filter_map(|(id, guild, name)| {
            let candidates = s.config.media.candidates(id);
            let allowed = by_channel.remove(id).unwrap_or_default();
            if candidates.is_empty() && allowed.is_empty() && !restricted.contains(id) {
                return None;
            }
            Some(json!({
                "id": id, "guild": guild, "name": name, "candidates": candidates, "allowed": allowed, "allow_default": !restricted.contains(id)
            }))
        })
        .collect();
    let rooms: Vec<(String, i64)> =
        sqlx::query_as("SELECT backend_id,COUNT(*) FROM voice_room_backends GROUP BY backend_id")
            .fetch_all(&s.db)
            .await?;
    let events: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT e.at,coalesce(u.username,e.actor),e.action,e.target,e.details
         FROM admin_events e LEFT JOIN users u ON e.actor=u.id ORDER BY e.id DESC LIMIT 50",
    )
    .fetch_all(&s.db)
    .await?;
    let owner_username: Option<String> = match &settings.instance_owner_id {
        Some(id) => {
            sqlx::query_scalar("SELECT username FROM users WHERE id=?")
                .bind(id)
                .fetch_optional(&s.db)
                .await?
        }
        None => None,
    };
    let active_sessions = {
        let mut sessions = s.admin_sessions.0.lock().unwrap_or_else(|e| e.into_inner());
        let t = now();
        sessions.retain(|_, v| v.expires > t);
        if me.role == Role::Owner {
            sessions.len()
        } else {
            sessions.values().filter(|v| v.user == me.id).count()
        }
    };
    let totp_enabled: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM admin_totp WHERE user_id=? AND enabled=1)")
            .bind(&me.id)
            .fetch_one(&s.db)
            .await?;
    let alerts = compute_alerts(&s.db).await?;
    let role = std::env::var("TISCORD_ROLE").unwrap_or_else(|_| "standalone".into());
    let api_max_upload_mb = (crate::uploads::MAX_UPLOAD_BYTES / (1024 * 1024)) as i64;
    Ok(Json(json!({
        "me":{"id":me.id,"username":me.username,"role":me.role.as_str(),"allowed_hosts":me.allowed_hosts,"totp_enabled":totp_enabled},
        "hub":hub,"node":node, "role":role, "settings":settings, "owner_username":owner_username,
        "guilds":guilds, "roles":roles, "routes":routes, "voice_channels":voice_channels,
        "rooms":rooms,"backends":s.config.media.inventory(),"events":events,"alerts":alerts,
        "api_max_upload_mb":api_max_upload_mb,"active_sessions":active_sessions,
        "locked":{"primary_guild_id":hub_locked(),"instance_owner_id":owner_locked(),"name":s.config.node_name.is_some(),
            "region":s.config.node_region.is_some(),"country_code":s.config.node_country.is_some()},
        "sources":{
            "primary_guild_id": if hub_locked() { "env:TISCORD_PRIMARY_GUILD" } else { "database" },
            "instance_owner_id": if owner_locked() { "env:TISCORD_INSTANCE_OWNER" } else { "database" },
            "name": if s.config.node_name.is_some() { "env:TISCORD_NODE_NAME" } else { "database" },
            "region": if s.config.node_region.is_some() { "env:TISCORD_NODE_REGION" } else { "database" },
            "country_code": if s.config.node_country.is_some() { "env:TISCORD_NODE_COUNTRY" } else { "database" }
        }
    })))
}

#[derive(Deserialize)]
struct Quota {
    max_owned_servers: i64,
}
async fn quota(
    State(s): State<AppState>,
    actor: PanelUser,
    Path(id): Path<String>,
    Json(input): Json<Quota>,
) -> ApiResult<Json<Value>> {
    if !actor.role.can_manage_policy() {
        return Err(ApiError::Forbidden("policy admin or owner role required"));
    }
    if !(-1..=100).contains(&input.max_owned_servers) {
        return Err(ApiError::BadRequest("invalid quota"));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let old: i64 = sqlx::query_scalar(
        "SELECT max_owned_servers FROM guild_roles WHERE id=?
         AND guild_id=(SELECT primary_guild_id FROM app_settings WHERE id=1)",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Conflict("refresh the primary hub"))?;
    sqlx::query("UPDATE guild_roles SET max_owned_servers=? WHERE id=?")
        .bind(input.max_owned_servers)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    record(
        &mut tx,
        &actor,
        "role.quota",
        &id,
        json!({"before":old,"after":input.max_owned_servers}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
struct Regions {
    voice_backends: Vec<String>,
    allow_default: Option<bool>,
}
async fn regions(
    State(s): State<AppState>,
    actor: PanelUser,
    Path(id): Path<String>,
    Json(input): Json<Regions>,
) -> ApiResult<Json<Value>> {
    if !actor.role.can_manage_voice_regions() {
        return Err(ApiError::Forbidden("operator or owner role required"));
    }
    let _guard = s.config.media.changes.read().await;
    let ids = input.voice_backends;
    let candidates = s.config.media.candidates(&id);
    if ids.len() > candidates.len()
        || ids
            .iter()
            .enumerate()
            .any(|(i, b)| !candidates.contains(b) || ids[..i].contains(b))
    {
        return Err(ApiError::BadRequest("invalid voice backend allowlist"));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let _: String = sqlx::query_scalar("SELECT id FROM channels WHERE id=? AND kind='voice'")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ApiError::NotFound)?;
    let was_default = !media::regional_only(&mut tx, &id).await?;
    let allow_default = input.allow_default.unwrap_or(was_default);
    if !allow_default && ids.is_empty() {
        return Err(ApiError::BadRequest("select at least one destination"));
    }
    if was_default != allow_default {
        if actor.role == Role::Operator && !actor.allowed_hosts.is_empty() {
            return Err(ApiError::Forbidden(
                "unrestricted operator required to change the default route",
            ));
        }
        if allow_default {
            sqlx::query("DELETE FROM voice_regional_only WHERE channel_id=?")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query("INSERT INTO voice_regional_only(channel_id) VALUES(?)")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
    }
    let old: Vec<String> =
        sqlx::query_scalar("SELECT backend_id FROM voice_channel_backends WHERE channel_id=?")
            .bind(&id)
            .fetch_all(&mut *tx)
            .await?;
    if actor.role == Role::Operator && !actor.allowed_hosts.is_empty() {
        for backend in ids.iter().chain(old.iter()) {
            let added = ids.contains(backend) && !old.contains(backend);
            let removed = old.contains(backend) && !ids.contains(backend);
            if added || removed {
                let host_id: Option<String> =
                    sqlx::query_scalar("SELECT id FROM managed_hosts WHERE backend=?")
                        .bind(backend)
                        .fetch_optional(&mut *tx)
                        .await?;
                if !host_id
                    .as_deref()
                    .is_some_and(|h| actor.can_operate_host(h))
                {
                    return Err(ApiError::Forbidden(
                        "operator access to each changed backend host required",
                    ));
                }
            }
        }
    }
    sqlx::query("DELETE FROM voice_channel_backends WHERE channel_id=?")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    for backend in &ids {
        s.config
            .media
            .backend(backend)?
            .require_trusted(&mut tx)
            .await?;
        sqlx::query("INSERT INTO voice_channel_backends(channel_id,backend_id) VALUES (?,?)")
            .bind(&id)
            .bind(backend)
            .execute(&mut *tx)
            .await?;
    }
    record(
        &mut tx,
        &actor,
        "voice.regions",
        &id,
        json!({"before":old,"after":ids,"allow_default":allow_default,"previous_default":was_default}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true})))
}

async fn list_sessions(State(s): State<AppState>, me: PanelUser) -> Json<Value> {
    let t = now();
    let mut sessions = s.admin_sessions.0.lock().unwrap_or_else(|e| e.into_inner());
    sessions.retain(|_, v| v.expires > t);
    let mut items: Vec<Value> = sessions
        .iter()
        .filter(|(_, sess)| me.role == Role::Owner || sess.user == me.id)
        .map(|(digest, sess)| {
            json!({
                "id": &digest[..digest.len().min(8)],
                "username": sess.username,
                "created": sess.created,
                "expires": sess.expires,
                "current": digest == &me.digest,
            })
        })
        .collect();
    items.sort_by_key(|v| std::cmp::Reverse(v["created"].as_i64().unwrap_or(0)));
    Json(json!({"sessions": items}))
}

async fn revoke_other_sessions(State(s): State<AppState>, me: PanelUser) -> ApiResult<Json<Value>> {
    let revoked = {
        let mut sessions = s.admin_sessions.0.lock().unwrap_or_else(|e| e.into_inner());
        let before = sessions.len();
        let t = now();
        sessions.retain(|digest, v| {
            if v.expires <= t {
                return false;
            }
            if digest == &me.digest {
                return true;
            }
            me.role != Role::Owner && v.user != me.id
        });
        before.saturating_sub(sessions.len())
    };
    if revoked > 0 {
        let mut conn = s.db.acquire().await?;
        record(
            &mut conn,
            &me,
            "admin.sessions_revoked",
            &me.id,
            json!({"revoked": revoked}),
        )
        .await?;
    }
    Ok(Json(json!({"revoked": revoked})))
}

#[derive(Deserialize)]
struct EventQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    action: String,
}

async fn search_events(
    State(s): State<AppState>,
    _: PanelUser,
    Query(query): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    let q = query.q.trim().to_lowercase();
    let action = query.action.trim().to_string();
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT action FROM admin_events ORDER BY action")
            .fetch_all(&s.db)
            .await?;
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT e.at, coalesce(u.username, e.actor), e.action, e.target, e.details
         FROM admin_events e LEFT JOIN users u ON e.actor = u.id
         WHERE (?1 = '' OR e.action = ?1)
           AND (?2 = '' OR instr(lower(coalesce(u.username, e.actor)), ?2) > 0
                OR instr(lower(e.action), ?2) > 0
                OR instr(lower(e.target), ?2) > 0
                OR instr(lower(e.details), ?2) > 0)
         ORDER BY e.id DESC LIMIT 200",
    )
    .bind(&action)
    .bind(&q)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({"events": rows, "actions": actions})))
}

async fn effective_quota_in_hub(
    db: &SqlitePool,
    instance_owner_id: Option<&str>,
    hub_id: Option<&str>,
    user_id: &str,
) -> ApiResult<(i64, bool, Option<String>, Vec<(String, i64)>)> {
    if instance_owner_id == Some(user_id) {
        return Ok((-1, true, Some("instance_owner".into()), Vec::new()));
    }
    let Some(pgid) = hub_id else {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM guilds")
            .fetch_one(db)
            .await?;
        return Ok((if total == 0 { -1 } else { 0 }, false, None, Vec::new()));
    };
    let legacy: Option<String> =
        sqlx::query_scalar("SELECT role FROM guild_members WHERE guild_id=? AND user_id=?")
            .bind(pgid)
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    let Some(legacy_role) = legacy else {
        return Ok((0, false, None, Vec::new()));
    };
    let role_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT name, max_owned_servers, permissions FROM guild_roles WHERE guild_id=?1 AND is_default=1
         UNION ALL
         SELECT r.name, r.max_owned_servers, r.permissions FROM member_roles mr
         JOIN guild_roles r ON r.id=mr.role_id
         WHERE mr.guild_id=?1 AND mr.user_id=?2",
    )
    .bind(pgid)
    .bind(user_id)
    .fetch_all(db)
    .await?;
    let out_roles: Vec<(String, i64)> = role_rows.iter().map(|(n, q, _)| (n.clone(), *q)).collect();
    if legacy_role == "owner"
        || legacy_role == "admin"
        || role_rows
            .iter()
            .any(|(_, _, p)| (*p & crate::roles::PERM_ADMINISTRATOR) != 0)
    {
        return Ok((-1, true, Some(legacy_role), out_roles));
    }
    let mut best = 0i64;
    for (_, q, _) in &role_rows {
        if *q < 0 {
            best = -1;
            break;
        }
        if *q > best {
            best = *q;
        }
    }
    Ok((best, true, Some(legacy_role), out_roles))
}

async fn bulk_hub_quotas(
    db: &SqlitePool,
    instance_owner_id: Option<&str>,
    hub_id: Option<&str>,
    users: &[String],
) -> ApiResult<HashMap<String, i64>> {
    let mut out = HashMap::with_capacity(users.len());
    let Some(pgid) = hub_id else {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM guilds")
            .fetch_one(db)
            .await?;
        let fallback = if total == 0 { -1 } else { 0 };
        for uid in users {
            out.insert(
                uid.clone(),
                if instance_owner_id == Some(uid.as_str()) {
                    -1
                } else {
                    fallback
                },
            );
        }
        return Ok(out);
    };
    let members: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT user_id, role FROM guild_members WHERE guild_id=?",
    )
    .bind(pgid)
    .fetch_all(db)
    .await?
    .into_iter()
    .collect();
    let default_role: Option<(i64, i64)> = sqlx::query_as(
        "SELECT max_owned_servers, permissions FROM guild_roles WHERE guild_id=? AND is_default=1 LIMIT 1",
    )
    .bind(pgid)
    .fetch_optional(db)
    .await?;
    let member_role_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT mr.user_id, r.max_owned_servers, r.permissions
         FROM member_roles mr JOIN guild_roles r ON r.id=mr.role_id
         WHERE mr.guild_id=?",
    )
    .bind(pgid)
    .fetch_all(db)
    .await?;
    let mut extra_roles: HashMap<String, Vec<(i64, i64)>> = HashMap::new();
    for (uid, q, p) in member_role_rows {
        extra_roles.entry(uid).or_default().push((q, p));
    }
    for uid in users {
        if instance_owner_id == Some(uid.as_str()) {
            out.insert(uid.clone(), -1);
            continue;
        }
        let Some(legacy) = members.get(uid) else {
            out.insert(uid.clone(), 0);
            continue;
        };
        if legacy == "owner" || legacy == "admin" {
            out.insert(uid.clone(), -1);
            continue;
        }
        let mut best = 0i64;
        let mut unlimited = false;
        let roles_iter = default_role.iter().copied().chain(
            extra_roles
                .get(uid)
                .into_iter()
                .flat_map(|v| v.iter().copied()),
        );
        for (q, p) in roles_iter {
            if (p & crate::roles::PERM_ADMINISTRATOR) != 0 || q < 0 {
                unlimited = true;
                break;
            }
            if q > best {
                best = q;
            }
        }
        out.insert(uid.clone(), if unlimited { -1 } else { best });
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyPreviewBody {
    primary_guild_id: Option<String>,
    max_channels_per_guild: Option<i64>,
    max_categories_per_guild: Option<i64>,
    max_roles_per_guild: Option<i64>,
    max_members_per_guild: Option<i64>,
}

async fn policy_preview(
    State(s): State<AppState>,
    actor: PanelUser,
    Json(b): Json<PolicyPreviewBody>,
) -> ApiResult<Json<Value>> {
    if !actor.role.can_manage_policy() {
        return Err(ApiError::Forbidden("policy admin or owner role required"));
    }
    let settings = governance::load_instance_settings(&s).await?;
    let exceed_channels: i64 = match b.max_channels_per_guild {
        Some(limit) => {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM (SELECT guild_id FROM channels GROUP BY guild_id HAVING COUNT(*) > ?)",
            )
            .bind(limit)
            .fetch_one(&s.db)
            .await?
        }
        None => 0,
    };
    let exceed_categories: i64 = match b.max_categories_per_guild {
        Some(limit) => {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM (SELECT guild_id FROM channel_categories GROUP BY guild_id HAVING COUNT(*) > ?)",
            )
            .bind(limit)
            .fetch_one(&s.db)
            .await?
        }
        None => 0,
    };
    let exceed_roles: i64 = match b.max_roles_per_guild {
        Some(limit) => {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM (SELECT guild_id FROM guild_roles GROUP BY guild_id HAVING COUNT(*) > ?)",
            )
            .bind(limit)
            .fetch_one(&s.db)
            .await?
        }
        None => 0,
    };
    let exceed_members: i64 = match b.max_members_per_guild {
        Some(limit) => {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM (SELECT guild_id FROM guild_members GROUP BY guild_id HAVING COUNT(*) > ?)",
            )
            .bind(limit)
            .fetch_one(&s.db)
            .await?
        }
        None => 0,
    };

    let mut hub_change = Value::Null;
    if let Some(new_hub) = b
        .primary_guild_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        && settings.primary_guild_id.as_deref() != Some(new_hub)
    {
        let new_name: String = sqlx::query_scalar("SELECT name FROM guilds WHERE id=?")
            .bind(new_hub)
            .fetch_optional(&s.db)
            .await?
            .ok_or(ApiError::BadRequest(
                "selected primary server does not exist",
            ))?;
        let users: Vec<String> = sqlx::query_scalar("SELECT id FROM users WHERE is_bot=0")
            .fetch_all(&s.db)
            .await?;
        let owned_map: HashMap<String, i64> = sqlx::query_as::<_, (String, i64)>(
            "SELECT owner_id, COUNT(*) FROM guilds GROUP BY owner_id",
        )
        .fetch_all(&s.db)
        .await?
        .into_iter()
        .collect();
        let before_quotas = bulk_hub_quotas(
            &s.db,
            settings.instance_owner_id.as_deref(),
            settings.primary_guild_id.as_deref(),
            &users,
        )
        .await?;
        let after_quotas = bulk_hub_quotas(
            &s.db,
            settings.instance_owner_id.as_deref(),
            Some(new_hub),
            &users,
        )
        .await?;
        let mut changed_users = 0usize;
        let mut gained_creation = 0usize;
        let mut lost_creation = 0usize;
        for uid in &users {
            let owned = owned_map.get(uid).copied().unwrap_or(0);
            let before_max = before_quotas.get(uid).copied().unwrap_or(0);
            let after_max = after_quotas.get(uid).copied().unwrap_or(0);
            if before_max != after_max {
                changed_users += 1;
                let could_before = before_max < 0 || owned < before_max;
                let could_after = after_max < 0 || owned < after_max;
                if !could_before && could_after {
                    gained_creation += 1;
                } else if could_before && !could_after {
                    lost_creation += 1;
                }
            }
        }
        hub_change = json!({
            "new_hub_id": new_hub,
            "new_hub_name": new_name,
            "total_users": users.len(),
            "changed_users": changed_users,
            "gained_creation": gained_creation,
            "lost_creation": lost_creation,
        });
    }

    Ok(Json(json!({
        "exceeding": {
            "channels": exceed_channels,
            "categories": exceed_categories,
            "roles": exceed_roles,
            "members": exceed_members,
        },
        "hub_change": hub_change,
    })))
}

#[derive(Deserialize)]
struct UserSearchQuery {
    #[serde(default)]
    q: String,
}

async fn user_quota_lookup(
    State(s): State<AppState>,
    _: PanelUser,
    Query(query): Query<UserSearchQuery>,
) -> ApiResult<Json<Value>> {
    let settings = governance::load_instance_settings(&s).await?;
    let q = query.q.trim().to_lowercase();
    let users: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, username FROM users
         WHERE is_bot = 0
           AND (?1 = '' OR instr(lower(username), ?1) > 0 OR id = ?2)
         ORDER BY username LIMIT 20",
    )
    .bind(&q)
    .bind(query.q.trim())
    .fetch_all(&s.db)
    .await?;

    let mut items = Vec::with_capacity(users.len());
    for (uid, username) in users {
        let owned: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM guilds WHERE owner_id=?")
            .bind(&uid)
            .fetch_one(&s.db)
            .await?;
        let is_owner = settings.instance_owner_id.as_deref() == Some(uid.as_str());
        let (max_owned, is_member, legacy_role, roles) = effective_quota_in_hub(
            &s.db,
            settings.instance_owner_id.as_deref(),
            settings.primary_guild_id.as_deref(),
            &uid,
        )
        .await?;
        let can_create = max_owned < 0 || owned < max_owned;
        let reason = if is_owner {
            "Installation owner exception (unlimited)".to_string()
        } else if settings.primary_guild_id.is_none() {
            if can_create {
                "No primary Hub configured yet (first server allowed)".to_string()
            } else {
                "No primary Hub configured and servers already exist".to_string()
            }
        } else if !is_member {
            "Not a member of the primary Hub".to_string()
        } else if matches!(legacy_role.as_deref(), Some("owner" | "admin")) {
            "Primary Hub owner/administrator exception (unlimited)".to_string()
        } else if max_owned == 0 {
            "Effective primary Hub role quota is 0".to_string()
        } else if max_owned < 0 {
            format!("Allowed (unlimited; currently owns {owned})")
        } else if owned >= max_owned {
            format!("Reached server limit ({owned} / {max_owned})")
        } else {
            format!("Allowed ({owned} / {max_owned} used)")
        };
        items.push(json!({
            "id": uid,
            "username": username,
            "is_instance_owner": is_owner,
            "primary_guild_name": settings.primary_guild_name,
            "is_hub_member": is_member,
            "hub_legacy_role": legacy_role,
            "hub_roles": roles,
            "max_owned_servers": max_owned,
            "owned_servers_count": owned,
            "can_create_servers": can_create,
            "reason": reason,
        }));
    }
    Ok(Json(json!({"users": items})))
}

async fn route_preview(
    State(s): State<AppState>,
    _: PanelUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let channel: (String, String, String) = sqlx::query_as(
        "SELECT c.id, g.name, c.name FROM channels c JOIN guilds g ON g.id=c.guild_id
         WHERE c.id=? AND c.kind='voice'",
    )
    .bind(&id)
    .fetch_optional(&s.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    let active_room: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT backend_id, room_name, last_token_at FROM voice_room_backends WHERE channel_id=?",
    )
    .bind(&id)
    .fetch_optional(&s.db)
    .await?;

    let allowed: Vec<String> =
        sqlx::query_scalar("SELECT backend_id FROM voice_channel_backends WHERE channel_id=?")
            .bind(&id)
            .fetch_all(&s.db)
            .await?;
    let candidates = s.config.media.candidates(&id);

    let allow_default = !media::regional_only(&mut *s.db.acquire().await?, &id).await?;
    let mut ordered = vec![media::DEFAULT.to_string()];
    for c in &candidates {
        if !ordered.contains(c) {
            ordered.push(c.clone());
        }
    }
    for a in &allowed {
        if !ordered.contains(a) {
            ordered.push(a.clone());
        }
    }

    let mut destinations = Vec::with_capacity(ordered.len());
    let mut selectable_ids = Vec::new();
    for backend_id in ordered {
        let is_default = backend_id == media::DEFAULT;
        let is_candidate = is_default || candidates.contains(&backend_id);
        let is_allowed = if is_default {
            allow_default
        } else {
            allowed.contains(&backend_id)
        };
        let rooms: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM voice_room_backends WHERE backend_id=?")
                .bind(&backend_id)
                .fetch_one(&s.db)
                .await?;
        let draining_maint: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM host_jobs j JOIN managed_hosts h ON j.host=h.id
             WHERE h.backend=? AND j.closed IS NULL AND j.component!='web')",
        )
        .bind(&backend_id)
        .fetch_one(&s.db)
        .await?;

        let Ok(backend) = s.config.media.backend(&backend_id) else {
            destinations.push(json!({
                "id": backend_id,
                "region": "Missing from registry",
                "status": "Missing",
                "audio_only": true,
                "media_policy": "Unavailable",
                "rooms": rooms,
                "capacity": Value::Null,
                "allowed": is_allowed,
                "draining_maintenance": draining_maint,
                "peer_trusted": false,
                "selectable_next": false,
                "reason": "Not present in server media registry",
            }));
            continue;
        };

        let mut conn = s.db.acquire().await?;
        let peer_trusted = is_default || backend.require_trusted(&mut conn).await.is_ok();
        let at_capacity = !is_default && rooms >= i64::from(backend.max_rooms());
        let budget_blocked = if !is_default {
            let b_row: Option<(f64, i64, i64, String, i64)> = sqlx::query_as(
                "SELECT monthly_limit_gb, hard_pct, auto_block, period_month, accumulated_bytes
                 FROM regional_budgets WHERE backend=?",
            )
            .bind(&backend_id)
            .fetch_optional(&s.db)
            .await?;
            matches!(b_row, Some((limit_gb, hard_pct, auto_block, period, acc))
                if auto_block != 0 && limit_gb > 0.0
                && period == operations::current_month_utc(now())
                && ((acc as f64) / (1024.0 * 1024.0 * 1024.0)) >= limit_gb * ((hard_pct.max(1) as f64) / 100.0))
        } else {
            false
        };
        let reason = if draining_maint {
            "Draining for host maintenance"
        } else if budget_blocked {
            "Monthly regional traffic budget reached (auto-block enabled)"
        } else if !is_candidate {
            "Not configured as a candidate for this channel"
        } else if !is_allowed {
            "Not enabled in channel allowlist"
        } else if !backend.is_active() {
            "Backend status is not Active"
        } else if !backend.healthy() {
            "RoomService unavailable or checking"
        } else if at_capacity {
            "At room capacity"
        } else if !peer_trusted {
            "Media peer revoked or endpoint mismatch"
        } else {
            "Ready for next call"
        };
        let selectable = !draining_maint
            && !budget_blocked
            && is_candidate
            && is_allowed
            && backend.is_active()
            && backend.healthy()
            && !at_capacity
            && peer_trusted;
        if selectable {
            selectable_ids.push(backend_id.clone());
        }
        destinations.push(json!({
            "id": backend_id,
            "region": if backend.region.is_empty() { "Local" } else { &backend.region },
            "status": backend.status_label(),
            "audio_only": backend.audio_only(),
            "media_policy": if backend.audio_only() { "Microphone only (files, camera & screen stay on Primary)" } else { "Audio, camera & screen share" },
            "rooms": rooms,
            "capacity": (!is_default).then_some(backend.max_rooms()),
            "allowed": is_allowed,
            "draining_maintenance": draining_maint,
            "peer_trusted": peer_trusted,
            "selectable_next": selectable,
            "reason": reason,
        }));
    }

    let next_default = if selectable_ids.iter().any(|v| v == media::DEFAULT) {
        Some(media::DEFAULT.to_string())
    } else {
        selectable_ids.first().cloned()
    };

    Ok(Json(json!({
        "channel": {"id": channel.0, "guild": channel.1, "name": channel.2},
        "active_room": active_room.map(|(backend_id, room_name, last_token_at)| json!({
            "backend_id": backend_id,
            "room_name": room_name,
            "last_token_at": last_token_at,
        })),
        "next_default": next_default,
        "shows_picker": selectable_ids.len() > 1,
        "destinations": destinations,
    })))
}

#[derive(sqlx::FromRow)]
struct HybridRoomRow {
    backend: String,
    stream: String,
    channel_id: String,
    guild_name: String,
    channel_name: String,
    voice_id: Option<String>,
    voice_name: Option<String>,
    head: i64,
    device_count: i64,
}

async fn hybrid_status(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    let peers: Vec<(String, String, String, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT backend, node, endpoint, protocol, updated, revoked FROM media_peers ORDER BY backend",
    )
    .fetch_all(&s.db)
    .await?;
    let rooms: Vec<HybridRoomRow> = sqlx::query_as(
        "SELECT r.backend, r.stream, r.channel AS channel_id, g.name AS guild_name,
                c.name AS channel_name, r.voice AS voice_id, vc.name AS voice_name, r.head,
                (SELECT COUNT(*) FROM hybrid_devices d WHERE d.backend = r.backend) AS device_count
         FROM hybrid_rooms r
         JOIN channels c ON c.id = r.channel
         JOIN guilds g ON g.id = c.guild_id
         LEFT JOIN channels vc ON vc.id = r.voice
         ORDER BY r.backend",
    )
    .fetch_all(&s.db)
    .await?;
    let devices: Vec<(String, String, String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT d.id, d.backend, d.user_id, u.username, d.public_key, d.version, u.session_version
         FROM hybrid_devices d JOIN users u ON u.id = d.user_id
         ORDER BY d.backend, u.username",
    )
    .fetch_all(&s.db)
    .await?;
    let text_channels: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT c.id, c.guild_id, g.name, c.name FROM channels c JOIN guilds g ON g.id = c.guild_id
         WHERE c.kind = 'text' AND g.is_encrypted = 0 ORDER BY g.name, c.name",
    )
    .fetch_all(&s.db)
    .await?;
    let voice_channels: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT c.id, c.guild_id, g.name, c.name FROM channels c JOIN guilds g ON g.id = c.guild_id
         WHERE c.kind = 'voice' AND g.is_encrypted = 0 ORDER BY g.name, c.name",
    )
    .fetch_all(&s.db)
    .await?;

    Ok(Json(json!({
        "authority_enabled": s.authority.is_some(),
        "max_devices_per_backend": 32,
        "lease_ttl_secs": 86400,
        "peers": peers.into_iter().map(|(backend, node, endpoint, protocol, updated, revoked)| json!({
            "backend": backend, "node": node, "endpoint": endpoint,
            "protocol": protocol, "updated": updated, "revoked": revoked,
        })).collect::<Vec<_>>(),
        "rooms": rooms.into_iter().map(|r| json!({
            "backend": r.backend, "stream": r.stream, "channel_id": r.channel_id,
            "guild_name": r.guild_name, "channel_name": r.channel_name,
            "voice_id": r.voice_id, "voice_name": r.voice_name,
            "head": r.head, "device_count": r.device_count, "max_devices": 32,
        })).collect::<Vec<_>>(),
        "devices": devices.into_iter().map(|(id, backend, user_id, username, public_key, version, current_version)| json!({
            "id": id, "backend": backend, "user_id": user_id, "username": username,
            "public_key": public_key, "session_valid": version == current_version,
        })).collect::<Vec<_>>(),
        "text_channels": text_channels,
        "voice_channels": voice_channels,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HybridGrantBody {
    backend: String,
    channel_id: String,
    voice_channel_id: Option<String>,
    user_id: String,
    public_key: String,
    password: String,
}

async fn hybrid_grant(
    State(s): State<AppState>,
    owner: Owner,
    Json(b): Json<HybridGrantBody>,
) -> ApiResult<Json<Value>> {
    if b.backend == media::DEFAULT {
        return Err(ApiError::BadRequest("select a regional backend"));
    }
    s.config.media.backend(&b.backend)?;
    operations::confirm(&s, &owner.id, b.password).await?;
    let voice = b
        .voice_channel_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("-");
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let granted = crate::hybrid::grant(
        &mut tx,
        &b.backend,
        b.channel_id.trim(),
        voice,
        b.user_id.trim(),
        b.public_key.trim(),
    )
    .await
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("UNIQUE") || msg.contains("limit") || msg.contains("mismatch") {
            ApiError::Conflict("device key already registered, room mismatch, or 32 device limit")
        } else {
            ApiError::BadRequest(
                "active peer, plaintext channel, member, and valid Ed25519 key required",
            )
        }
    })?;
    record(
        &mut tx,
        &owner,
        "hybrid.grant",
        &b.backend,
        json!({
            "device": granted["device"],
            "channel_id": b.channel_id.trim(),
            "voice_channel_id": (voice != "-").then_some(voice),
            "user_id": b.user_id.trim(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(granted))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HybridRevokeBody {
    password: String,
    reason: String,
}

async fn hybrid_revoke(
    State(s): State<AppState>,
    owner: Owner,
    Path(id): Path<String>,
    Json(b): Json<HybridRevokeBody>,
) -> ApiResult<Json<Value>> {
    if b.reason.trim().is_empty() || b.reason.len() > 250 {
        return Err(ApiError::BadRequest("enter a revocation reason"));
    }
    operations::confirm(&s, &owner.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<(String, String)> =
        sqlx::query_as("DELETE FROM hybrid_devices WHERE id=? RETURNING backend, user_id")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((backend, user_id)) = row else {
        return Err(ApiError::NotFound);
    };
    record(
        &mut tx,
        &owner,
        "hybrid.revoke",
        &backend,
        json!({"device": id, "user_id": user_id, "reason": b.reason.trim()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "ok": true,
        "note": "Removed on Primary. If the regional host is offline, existing leases can remain valid up to 24 hours until sync or expiry."
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferInstanceOwnerBody {
    target_user_id: String,
    password: String,
    reason: String,
}

async fn transfer_instance_owner(
    State(s): State<AppState>,
    owner: Owner,
    Json(b): Json<TransferInstanceOwnerBody>,
) -> ApiResult<Json<Value>> {
    if owner_locked() {
        return Err(ApiError::Conflict(
            "instance owner is managed by TISCORD_INSTANCE_OWNER",
        ));
    }
    let target = b.target_user_id.trim();
    if target.is_empty() || target == owner.id || b.reason.trim().is_empty() || b.reason.len() > 250
    {
        return Err(ApiError::BadRequest(
            "choose another user and enter a reason",
        ));
    }
    operations::confirm(&s, &owner.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let target_name: Option<String> =
        sqlx::query_scalar("SELECT username FROM users WHERE id=? AND is_bot=0")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(target_name) = target_name else {
        return Err(ApiError::BadRequest("target user not found"));
    };
    let old_owner: Option<String> =
        sqlx::query_scalar("SELECT instance_owner_id FROM app_settings WHERE id=1")
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("UPDATE app_settings SET instance_owner_id=?, updated_at=? WHERE id=1")
        .bind(target)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM admin_members WHERE user_id=?")
        .bind(target)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM admin_codes WHERE owner_id=?")
        .bind(&owner.id)
        .execute(&mut *tx)
        .await?;
    record(
        &mut tx,
        &owner,
        "instance.owner_transfer",
        target,
        json!({
            "before": old_owner,
            "after": target,
            "after_username": target_name,
            "reason": b.reason.trim(),
        }),
    )
    .await?;
    tx.commit().await?;
    s.admin_sessions
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    Ok(Json(json!({"ok": true, "instance_owner_id": target})))
}

async fn totp_status(State(s): State<AppState>, me: PanelUser) -> ApiResult<Json<Value>> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT enabled FROM admin_totp WHERE user_id=?")
        .bind(&me.id)
        .fetch_optional(&s.db)
        .await?;
    Ok(Json(json!({
        "enabled": matches!(row, Some((1,))),
        "pending": matches!(row, Some((0,))),
    })))
}

async fn totp_setup(State(s): State<AppState>, me: PanelUser) -> ApiResult<Json<Value>> {
    let already: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM admin_totp WHERE user_id=? AND enabled=1)")
            .bind(&me.id)
            .fetch_one(&s.db)
            .await?;
    if already {
        return Err(ApiError::Conflict(
            "disable existing 2FA before setting up a new secret",
        ));
    }
    let raw = tiscord_crypto::random_bytes::<20>()
        .map_err(|_| ApiError::Internal("rng failed".into()))?;
    let (ct, nonce) = totp::seal_secret(totp_wrap_secret(&s.config), &me.id, &raw)
        .map_err(|e| ApiError::Internal(e.into()))?;
    let secret_b32 = totp::base32_encode(&raw);
    let node = node_info::load_node_info(&s).await?;
    let issuer = format!("Tiscord ({})", node.name);
    let uri = totp::otpauth_uri(&issuer, &me.username, &secret_b32);
    sqlx::query(
        "INSERT INTO admin_totp(user_id, secret_ct, secret_nonce, enabled, last_step, updated_at)
         VALUES (?,?,?,0,0,?)
         ON CONFLICT(user_id) DO UPDATE SET secret_ct=excluded.secret_ct, secret_nonce=excluded.secret_nonce,
         enabled=0, last_step=0, updated_at=excluded.updated_at",
    )
    .bind(&me.id)
    .bind(&ct)
    .bind(&nonce)
    .bind(now())
    .execute(&s.db)
    .await?;
    Ok(Json(json!({
        "secret_base32": secret_b32,
        "otpauth_uri": uri,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpConfirmBody {
    code: String,
    password: String,
}

async fn totp_enable(
    State(s): State<AppState>,
    me: PanelUser,
    Json(b): Json<TotpConfirmBody>,
) -> ApiResult<Json<Value>> {
    operations::confirm(&s, &me.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<(String, String, i64)> =
        sqlx::query_as("SELECT secret_ct, secret_nonce, enabled FROM admin_totp WHERE user_id=?")
            .bind(&me.id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((ct, nonce, enabled)) = row else {
        return Err(ApiError::BadRequest("start 2FA setup first"));
    };
    if enabled != 0 {
        return Err(ApiError::Conflict("2FA is already enabled"));
    }
    let secret = totp::open_secret(totp_wrap_secret(&s.config), &me.id, &ct, &nonce)
        .map_err(|e| ApiError::Internal(e.into()))?;
    let Some(step) = totp::verify_code(&secret, &b.code, now(), 0) else {
        return Err(ApiError::BadRequest("invalid 6-digit authenticator code"));
    };
    sqlx::query("UPDATE admin_totp SET enabled=1, last_step=?, updated_at=? WHERE user_id=?")
        .bind(step)
        .bind(now())
        .bind(&me.id)
        .execute(&mut *tx)
        .await?;
    record(&mut tx, &me, "admin.totp_enabled", &me.id, json!({})).await?;
    tx.commit().await?;
    // Revoke any other active panel sessions for this user now that 2FA is active.
    s.admin_sessions
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|digest, v| v.user != me.id || digest == &me.digest);
    Ok(Json(json!({"enabled": true})))
}

async fn totp_disable(
    State(s): State<AppState>,
    me: PanelUser,
    Json(b): Json<TotpConfirmBody>,
) -> ApiResult<Json<Value>> {
    operations::confirm(&s, &me.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT secret_ct, secret_nonce, last_step FROM admin_totp WHERE user_id=? AND enabled=1",
    )
    .bind(&me.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((ct, nonce, last_step)) = row else {
        return Err(ApiError::BadRequest("2FA is not enabled"));
    };
    let secret = totp::open_secret(totp_wrap_secret(&s.config), &me.id, &ct, &nonce)
        .map_err(|e| ApiError::Internal(e.into()))?;
    if totp::verify_code(&secret, &b.code, now(), last_step).is_none() {
        return Err(ApiError::BadRequest("invalid 6-digit authenticator code"));
    }
    sqlx::query("DELETE FROM admin_totp WHERE user_id=?")
        .bind(&me.id)
        .execute(&mut *tx)
        .await?;
    record(&mut tx, &me, "admin.totp_disabled", &me.id, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({"enabled": false})))
}

#[derive(sqlx::FromRow)]
struct AdminMemberRow {
    user_id: String,
    username: String,
    role: String,
    allowed_hosts: String,
    granted_by: String,
    created_at: i64,
    totp_enabled: i64,
}

async fn list_members(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    let owner_row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT u.id, u.username,
                EXISTS(SELECT 1 FROM admin_totp t WHERE t.user_id=u.id AND t.enabled=1)
         FROM users u JOIN app_settings a ON a.instance_owner_id=u.id WHERE a.id=1",
    )
    .fetch_optional(&s.db)
    .await?;
    let rows: Vec<AdminMemberRow> = sqlx::query_as(
        "SELECT m.user_id, u.username, m.role, m.allowed_hosts,
                coalesce(g.username, m.granted_by) AS granted_by, m.created_at,
                EXISTS(SELECT 1 FROM admin_totp t WHERE t.user_id=m.user_id AND t.enabled=1) AS totp_enabled
         FROM admin_members m
         JOIN users u ON u.id = m.user_id
         LEFT JOIN users g ON g.id = m.granted_by
         ORDER BY m.created_at ASC",
    )
    .fetch_all(&s.db)
    .await?;
    let hosts: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, name, role FROM managed_hosts ORDER BY name")
            .fetch_all(&s.db)
            .await?;
    Ok(Json(json!({
        "owner": owner_row.map(|(id, username, totp_enabled)| json!({
            "user_id": id, "username": username, "role": "owner", "totp_enabled": totp_enabled != 0,
        })),
        "members": rows.into_iter().map(|r| {
            let allowed: Vec<String> = serde_json::from_str(&r.allowed_hosts).unwrap_or_default();
            json!({
                "user_id": r.user_id, "username": r.username, "role": r.role,
                "allowed_hosts": allowed, "granted_by": r.granted_by,
                "created_at": r.created_at, "totp_enabled": r.totp_enabled != 0,
            })
        }).collect::<Vec<_>>(),
        "hosts": hosts,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantMemberBody {
    user_id: String,
    role: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    reason: String,
    password: String,
}

async fn grant_member(
    State(s): State<AppState>,
    owner: Owner,
    Json(b): Json<GrantMemberBody>,
) -> ApiResult<Json<Value>> {
    let target = b.user_id.trim();
    if target.is_empty()
        || target == owner.id
        || Role::from_db(&b.role).is_none()
        || b.reason.trim().is_empty()
        || b.reason.len() > 250
    {
        return Err(ApiError::BadRequest(
            "choose another user, valid role, and reason",
        ));
    }
    operations::confirm(&s, &owner.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let username: Option<String> =
        sqlx::query_scalar("SELECT username FROM users WHERE id=? AND is_bot=0")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(username) = username else {
        return Err(ApiError::BadRequest("user not found"));
    };
    let mut allowed = Vec::new();
    if b.role == "operator" {
        for hid in b.allowed_hosts {
            let trimmed = hid.trim().to_string();
            if trimmed.is_empty() || allowed.contains(&trimmed) {
                continue;
            }
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM managed_hosts WHERE id=?)")
                    .bind(&trimmed)
                    .fetch_one(&mut *tx)
                    .await?;
            if !exists {
                return Err(ApiError::BadRequest("unknown managed host in scope"));
            }
            allowed.push(trimmed);
        }
    }
    let old: Option<(String, String)> =
        sqlx::query_as("SELECT role, allowed_hosts FROM admin_members WHERE user_id=?")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?;
    let allowed_json = serde_json::json!(&allowed).to_string();
    sqlx::query(
        "INSERT INTO admin_members(user_id, role, allowed_hosts, granted_by, created_at)
         VALUES (?,?,?,?,?)
         ON CONFLICT(user_id) DO UPDATE SET role=excluded.role, allowed_hosts=excluded.allowed_hosts,
         granted_by=excluded.granted_by, created_at=excluded.created_at",
    )
    .bind(target)
    .bind(&b.role)
    .bind(&allowed_json)
    .bind(&owner.id)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    record(
        &mut tx,
        &owner,
        "admin.member_grant",
        target,
        json!({
            "username": username,
            "before": old.map(|(r, h)| json!({"role": r, "allowed_hosts": h})),
            "after": {"role": b.role, "allowed_hosts": allowed},
            "reason": b.reason.trim(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminActionBody {
    reason: String,
    password: String,
}

async fn revoke_member(
    State(s): State<AppState>,
    owner: Owner,
    Path(id): Path<String>,
    Json(b): Json<AdminActionBody>,
) -> ApiResult<Json<Value>> {
    if id == owner.id || b.reason.trim().is_empty() || b.reason.len() > 250 {
        return Err(ApiError::BadRequest(
            "cannot revoke the installation owner; enter a reason",
        ));
    }
    operations::confirm(&s, &owner.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let removed: Option<(String,)> =
        sqlx::query_as("DELETE FROM admin_members WHERE user_id=? RETURNING role")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((old_role,)) = removed else {
        return Err(ApiError::NotFound);
    };
    record(
        &mut tx,
        &owner,
        "admin.member_revoke",
        &id,
        json!({"before_role": old_role, "reason": b.reason.trim()}),
    )
    .await?;
    tx.commit().await?;
    s.admin_sessions.revoke_user(&id);
    Ok(Json(json!({"ok": true})))
}

async fn reset_member_totp(
    State(s): State<AppState>,
    owner: Owner,
    Path(id): Path<String>,
    Json(b): Json<AdminActionBody>,
) -> ApiResult<Json<Value>> {
    if b.reason.trim().is_empty() || b.reason.len() > 250 {
        return Err(ApiError::BadRequest("enter a reset reason"));
    }
    operations::confirm(&s, &owner.id, b.password).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let deleted = sqlx::query("DELETE FROM admin_totp WHERE user_id=?")
        .bind(&id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::NotFound);
    }
    record(
        &mut tx,
        &owner,
        "admin.totp_reset",
        &id,
        json!({"reason": b.reason.trim()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(sqlx::FromRow)]
struct BudgetRow {
    backend: String,
    monthly_limit_gb: f64,
    warn_pct: i64,
    hard_pct: i64,
    auto_block: i64,
    period_month: String,
    accumulated_bytes: i64,
    updated_at: i64,
}

async fn list_budgets(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    let month = operations::current_month_utc(now());
    let rows: Vec<BudgetRow> = sqlx::query_as(
        "SELECT backend, monthly_limit_gb, warn_pct, hard_pct, auto_block, period_month, accumulated_bytes, updated_at
         FROM regional_budgets ORDER BY backend",
    )
    .fetch_all(&s.db)
    .await?;
    let by_id: HashMap<String, BudgetRow> =
        rows.into_iter().map(|r| (r.backend.clone(), r)).collect();
    let mut items = Vec::new();
    for entry in s.config.media.inventory() {
        let Some(id) = entry["id"].as_str() else {
            continue;
        };
        if id == media::DEFAULT {
            continue;
        }
        let region = entry["region"].as_str().unwrap_or("");
        let (limit_gb, warn_pct, hard_pct, auto_block, acc_bytes, updated_at) = match by_id.get(id)
        {
            Some(r) => (
                r.monthly_limit_gb,
                r.warn_pct,
                r.hard_pct,
                r.auto_block != 0,
                if r.period_month == month {
                    r.accumulated_bytes
                } else {
                    0
                },
                r.updated_at,
            ),
            None => (0.0, 80, 100, false, 0, 0),
        };
        let used_gb = (acc_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        let pct = if limit_gb > 0.0 {
            Some(((used_gb / limit_gb) * 1000.0).round() / 10.0)
        } else {
            None
        };
        items.push(json!({
            "backend": id,
            "region": region,
            "period_month": month,
            "monthly_limit_gb": limit_gb,
            "warn_pct": warn_pct,
            "hard_pct": hard_pct,
            "auto_block": auto_block,
            "accumulated_bytes": acc_bytes,
            "estimated_gb": (used_gb * 1000.0).round() / 1000.0,
            "percent_used": pct,
            "updated_at": updated_at,
        }));
    }
    Ok(Json(json!({
        "period_month": month,
        "note": "Restart-safe host counter estimate. Provider billing is tracked separately. Hybrid outage recovery uses its own independent policy.",
        "budgets": items,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBudgetBody {
    monthly_limit_gb: f64,
    warn_pct: i64,
    hard_pct: i64,
    auto_block: bool,
}

async fn update_budget(
    State(s): State<AppState>,
    owner: Owner,
    Path(backend): Path<String>,
    Json(b): Json<UpdateBudgetBody>,
) -> ApiResult<Json<Value>> {
    if backend == media::DEFAULT {
        return Err(ApiError::BadRequest("budgets apply to regional backends"));
    }
    s.config.media.backend(&backend)?;
    if !b.monthly_limit_gb.is_finite()
        || b.monthly_limit_gb < 0.0
        || b.monthly_limit_gb > 1_000_000.0
        || !(1..=100).contains(&b.warn_pct)
        || !(1..=200).contains(&b.hard_pct)
        || b.warn_pct > b.hard_pct
    {
        return Err(ApiError::BadRequest("invalid budget or alert thresholds"));
    }
    let ts = now();
    let month = operations::current_month_utc(ts);
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO regional_budgets(backend, monthly_limit_gb, warn_pct, hard_pct, auto_block, period_month, updated_at)
         VALUES (?,?,?,?,?,?,?)
         ON CONFLICT(backend) DO UPDATE SET
           monthly_limit_gb=excluded.monthly_limit_gb,
           warn_pct=excluded.warn_pct,
           hard_pct=excluded.hard_pct,
           auto_block=excluded.auto_block,
           updated_at=excluded.updated_at",
    )
    .bind(&backend)
    .bind(b.monthly_limit_gb)
    .bind(b.warn_pct)
    .bind(b.hard_pct)
    .bind(i64::from(b.auto_block))
    .bind(&month)
    .bind(ts)
    .execute(&mut *tx)
    .await?;
    record(
        &mut tx,
        &owner,
        "budget.update",
        &backend,
        json!({
            "monthly_limit_gb": b.monthly_limit_gb,
            "warn_pct": b.warn_pct,
            "hard_pct": b.hard_pct,
            "auto_block": b.auto_block,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(sqlx::FromRow)]
struct RecoveryRow {
    id: String,
    host_id: Option<String>,
    kind: String,
    target_location: String,
    verified_files: i64,
    duration_secs: i64,
    ok: i64,
    notes: String,
    recorded_by: String,
    created_at: i64,
}

async fn list_recovery(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    let rows: Vec<RecoveryRow> = sqlx::query_as(
        "SELECT r.id, r.host_id, r.kind, r.target_location, r.verified_files, r.duration_secs,
                r.ok, r.notes, coalesce(u.username, r.recorded_by) AS recorded_by, r.created_at
         FROM recovery_checks r LEFT JOIN users u ON u.id = r.recorded_by
         ORDER BY r.created_at DESC LIMIT 30",
    )
    .fetch_all(&s.db)
    .await?;
    let last_backup = rows.iter().find(|r| r.kind == "backup" && r.ok != 0);
    let last_restore = rows.iter().find(|r| r.kind == "restore_test" && r.ok != 0);
    let to_json = |r: &RecoveryRow| {
        json!({
            "id": r.id, "host_id": r.host_id, "kind": r.kind,
            "target_location": r.target_location, "verified_files": r.verified_files != 0,
            "duration_secs": r.duration_secs, "ok": r.ok != 0,
            "notes": r.notes, "recorded_by": r.recorded_by, "created_at": r.created_at,
        })
    };
    Ok(Json(json!({
        "last_backup": last_backup.map(to_json),
        "last_restore_test": last_restore.map(to_json),
        "checks": rows.iter().map(to_json).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordRecoveryBody {
    kind: String,
    host_id: Option<String>,
    target_location: String,
    verified_files: bool,
    duration_secs: i64,
    ok: bool,
    #[serde(default)]
    notes: String,
}

async fn record_recovery(
    State(s): State<AppState>,
    actor: PanelUser,
    Json(b): Json<RecordRecoveryBody>,
) -> ApiResult<Json<Value>> {
    if !matches!(actor.role, Role::Owner | Role::Operator) {
        return Err(ApiError::Forbidden("owner or operator role required"));
    }
    if !matches!(b.kind.as_str(), "backup" | "restore_test")
        || b.target_location.trim().is_empty()
        || b.target_location.len() > 200
        || !(0..=86_400).contains(&b.duration_secs)
        || b.notes.len() > 300
    {
        return Err(ApiError::BadRequest("invalid recovery check fields"));
    }
    let host = b
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    if actor.role == Role::Operator && !actor.allowed_hosts.is_empty() && host.is_none() {
        return Err(ApiError::Forbidden("select an allowed host"));
    }
    if let Some(hid) = &host
        && !actor.can_operate_host(hid)
    {
        return Err(ApiError::Forbidden("operator access to this host required"));
    }
    let id = new_id();
    let ts = now();
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(hid) = &host {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM managed_hosts WHERE id=?)")
                .bind(hid)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            return Err(ApiError::BadRequest("unknown host"));
        }
    }
    sqlx::query(
        "INSERT INTO recovery_checks(id, host_id, kind, target_location, verified_files, duration_secs, ok, notes, recorded_by, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&id)
    .bind(&host)
    .bind(&b.kind)
    .bind(b.target_location.trim())
    .bind(i64::from(b.verified_files))
    .bind(b.duration_secs)
    .bind(i64::from(b.ok))
    .bind(b.notes.trim())
    .bind(&actor.id)
    .bind(ts)
    .execute(&mut *tx)
    .await?;
    record(
        &mut tx,
        &actor,
        "recovery.record",
        &id,
        json!({
            "kind": b.kind,
            "host_id": host,
            "target_location": b.target_location.trim(),
            "verified_files": b.verified_files,
            "duration_secs": b.duration_secs,
            "ok": b.ok,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id": id, "created_at": ts})))
}

async fn compute_alerts(db: &SqlitePool) -> ApiResult<Vec<Value>> {
    let t = now();
    let month = operations::current_month_utc(t);
    let mut alerts = Vec::new();

    // 1. Host reachability, disk, services, hybrid queue, replica lag.
    let hosts: Vec<(String, String, String, i64, i64, String)> = sqlx::query_as(
        "SELECT id, name, role, seen, expires, telemetry FROM managed_hosts ORDER BY name",
    )
    .fetch_all(db)
    .await?;
    for (id, name, role, seen, expires, tel_raw) in hosts {
        if expires == 0 && (seen == 0 || t - seen >= 90) {
            alerts.push(json!({
                "severity": "error", "code": "host_unreachable", "target": name,
                "detail": format!("Host {name} ({role}) has not reported a heartbeat recently ({id}).")
            }));
            continue;
        }
        let Ok(tel) = serde_json::from_str::<operations::Telemetry>(&tel_raw) else {
            continue;
        };
        if let Some(free_pct) = tel
            .disk_free_bytes
            .saturating_mul(100)
            .checked_div(tel.disk_total_bytes)
            && (tel.disk_free_bytes < 4 * 1024 * 1024 * 1024 || free_pct < 15)
        {
            alerts.push(json!({
                "severity": "warn", "code": "low_disk", "target": name,
                "detail": format!("Low disk space on {name}: {:.1} GiB free ({free_pct}%).", (tel.disk_free_bytes as f64) / (1024.0 * 1024.0 * 1024.0))
            }));
        }
        for svc in &tel.services {
            if !svc.state.to_ascii_lowercase().starts_with("running")
                && !svc.state.to_ascii_lowercase().starts_with("up")
            {
                alerts.push(json!({
                    "severity": "error", "code": "service_unhealthy", "target": format!("{name}/{}", svc.name),
                    "detail": format!("Service {} on {name} reports state '{}'.", svc.name, svc.state)
                }));
            }
        }
        if let Some(hy) = &tel.hybrid
            && (hy.mode != "connected" || hy.failed > 0 || hy.failures > 0)
        {
            alerts.push(json!({
                "severity": "warn", "code": "hybrid_attention", "target": name,
                "detail": format!("Hybrid {name}: mode={}, queued={}, failed={}, failures={}.", hy.mode, hy.queued, hy.failed, hy.failures)
            }));
        }
        if let Some(rep) = &tel.replica
            && rep.db_age_secs.is_some_and(|age| age > 3600)
        {
            alerts.push(json!({
                "severity": "warn", "code": "replica_lag", "target": name,
                "detail": format!("Replica {name} database copy is {}s old (epoch {}).", rep.db_age_secs.unwrap_or(0), rep.epoch)
            }));
        }
    }

    // 2. Regional traffic budgets.
    let budgets: Vec<BudgetRow> = sqlx::query_as(
        "SELECT backend, monthly_limit_gb, warn_pct, hard_pct, auto_block, period_month, accumulated_bytes, updated_at
         FROM regional_budgets WHERE monthly_limit_gb > 0",
    )
    .fetch_all(db)
    .await?;
    for b in budgets {
        if b.period_month != month {
            continue;
        }
        let used_gb = (b.accumulated_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        let pct = (used_gb / b.monthly_limit_gb) * 100.0;
        if pct >= b.hard_pct as f64 {
            alerts.push(json!({
                "severity": "error", "code": "budget_hard", "target": b.backend,
                "detail": format!("Regional backend {} reached {:.1}% of {:.1} GB budget ({}).",
                    b.backend, pct, b.monthly_limit_gb, if b.auto_block != 0 { "new rooms auto-blocked" } else { "warn only" })
            }));
        } else if pct >= b.warn_pct as f64 {
            alerts.push(json!({
                "severity": "warn", "code": "budget_warn", "target": b.backend,
                "detail": format!("Regional backend {} reached {:.1}% of {:.1} GB monthly budget.", b.backend, pct, b.monthly_limit_gb)
            }));
        }
    }

    // 3. Pending maintenance jobs awaiting operator review.
    let pending: Option<(String, String)> =
        sqlx::query_as("SELECT host, status FROM host_jobs WHERE closed IS NULL LIMIT 1")
            .fetch_optional(db)
            .await?;
    if let Some((host, status)) = pending {
        alerts.push(json!({
            "severity": "warn", "code": "maintenance_open", "target": host,
            "detail": format!("Open maintenance job on host {host} (status: {status}).")
        }));
    }

    Ok(alerts)
}

async fn get_alerts(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    Ok(Json(json!({"alerts": compute_alerts(&s.db).await?})))
}

// ---------- Linux Server Diagnostics & Encrypted Runtime .env Config ----------

async fn get_system_info(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    Ok(Json(crate::runtime_config::system_diagnostics(&s).await?))
}

async fn check_voice(State(s): State<AppState>, actor: PanelUser) -> ApiResult<Json<Value>> {
    if actor.role != Role::Owner {
        return Err(ApiError::Forbidden("installation owner role required"));
    }
    // Probe only the active configuration. Never accept a URL from this request.
    let registry = &s.config.media;
    let control = if registry.default.control_url.is_empty() {
        "unconfigured"
    } else if registry.default.probe_control().await {
        "connected"
    } else {
        "failed"
    };
    Ok(Json(json!({
        "control": control,
        "last_webhook": registry.last_default_webhook.load(std::sync::atomic::Ordering::Relaxed),
    })))
}

async fn list_runtime_config(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    Ok(Json(crate::runtime_config::list_view(&s).await?))
}

#[derive(Deserialize)]
struct ConfigUpdateBody {
    values: HashMap<String, String>,
}

async fn update_runtime_config(
    State(s): State<AppState>,
    actor: PanelUser,
    Json(body): Json<ConfigUpdateBody>,
) -> ApiResult<Json<Value>> {
    if actor.role != Role::Owner {
        return Err(ApiError::Forbidden("installation owner role required"));
    }
    let updated = crate::runtime_config::upsert_values(&s, &actor, &body.values).await?;
    let view = crate::runtime_config::list_view(&s).await?;
    Ok(Json(
        json!({ "ok": true, "updated": updated, "config": view }),
    ))
}

async fn reset_runtime_config(
    State(s): State<AppState>,
    actor: PanelUser,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    if actor.role != Role::Owner {
        return Err(ApiError::Forbidden("installation owner role required"));
    }
    crate::runtime_config::reset_key(&s, &actor, &key).await?;
    let view = crate::runtime_config::list_view(&s).await?;
    Ok(Json(json!({ "ok": true, "config": view })))
}

#[derive(Deserialize)]
struct EnvExportBody {
    password: String,
}

async fn export_runtime_env(
    State(s): State<AppState>,
    actor: PanelUser,
    Json(body): Json<EnvExportBody>,
) -> ApiResult<Json<Value>> {
    if actor.role != Role::Owner {
        return Err(ApiError::Forbidden("installation owner role required"));
    }
    operations::confirm(&s, &actor.id, body.password).await?;
    let content = crate::runtime_config::export_env(&s).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    record(
        &mut tx,
        &actor,
        "config.export_env",
        "runtime_settings",
        json!({"exported": true}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "env": content })))
}

// External music bot management

async fn music_overview(State(s): State<AppState>, _: PanelUser) -> ApiResult<Json<Value>> {
    let guilds: Vec<(String, String, bool, bool)> = sqlx::query_as(
        "SELECT g.id,g.name,g.is_encrypted,COALESCE(a.enabled,1) FROM guilds g
         LEFT JOIN guild_bot_apps a ON a.guild_id=g.id AND a.app_id='music-player' ORDER BY g.name",
    )
    .fetch_all(&s.db)
    .await?;
    let guilds: Vec<_> = guilds
        .into_iter()
        .map(|(id, name, encrypted, enabled)| {
            json!({
                "id":id,"name":name,"is_encrypted":encrypted,"app_enabled":enabled
            })
        })
        .collect();
    Ok(Json(
        json!({"guilds":guilds,"bots":s.music_bridge.connected_bots_summary().await}),
    ))
}

async fn music_get_guild(
    State(s): State<AppState>,
    _: PanelUser,
    Path(guild_id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(crate::music::admin_guild_state(&s, &guild_id).await?))
}

async fn music_patch_guild(
    State(s): State<AppState>,
    actor: PanelUser,
    Path(guild_id): Path<String>,
    Json(body): Json<crate::music::UpdateSettingsBody>,
) -> ApiResult<Json<Value>> {
    if !matches!(actor.role, Role::Owner | Role::PolicyAdmin | Role::Operator) {
        return Err(ApiError::Forbidden("insufficient role"));
    }
    let state = crate::music::admin_update_settings(&s, &guild_id, body).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    record(
        &mut tx,
        &actor,
        "music.guild_settings",
        &guild_id,
        json!({"updated": true}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(state))
}

#[derive(Deserialize)]
struct AdminMusicControlBody {
    action: String,
}

async fn music_control_guild(
    State(s): State<AppState>,
    actor: PanelUser,
    Path(guild_id): Path<String>,
    Json(body): Json<AdminMusicControlBody>,
) -> ApiResult<Json<Value>> {
    if !matches!(actor.role, Role::Owner | Role::Operator) {
        return Err(ApiError::Forbidden("owner or operator role required"));
    }
    let state = crate::music::admin_control_guild(&s, &guild_id, body.action.trim()).await?;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    record(
        &mut tx,
        &actor,
        "music.guild_control",
        &guild_id,
        json!({ "action": body.action }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(state))
}

#[derive(Deserialize)]
struct ToggleMusicAppBody {
    enabled: bool,
}

async fn music_toggle_app(
    State(s): State<AppState>,
    actor: PanelUser,
    Path(guild_id): Path<String>,
    Json(body): Json<ToggleMusicAppBody>,
) -> ApiResult<Json<Value>> {
    if !matches!(actor.role, Role::Owner | Role::PolicyAdmin) {
        return Err(ApiError::Forbidden("owner or policy admin role required"));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO guild_bot_apps (guild_id, app_id, enabled, config_json, updated_at)
         VALUES (?, 'music-player', ?, '{}', ?)
         ON CONFLICT(guild_id, app_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at",
    )
    .bind(&guild_id)
    .bind(if body.enabled { 1i64 } else { 0i64 })
    .bind(now())
    .execute(&mut *tx)
    .await?;
    record(
        &mut tx,
        &actor,
        "music.app_toggle",
        &guild_id,
        json!({ "enabled": body.enabled }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "enabled": body.enabled })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        router,
        tests::{admin_login, call, register, test_state},
    };
    use axum::http::StatusCode;

    #[tokio::test]
    async fn policy_preview_quota_lookup_hub_swap_and_atomic_rejection() {
        let s = test_state().await;
        let app = router(s.clone());
        let (owner_chat, owner_id) = register(&app, "pol_owner").await;
        let (member_chat, member_id) = register(&app, "pol_member").await;
        let (_outsider_chat, outsider_id) = register(&app, "pol_outsider").await;

        let (_, hub1) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner_chat),
            json!({"name": "Hub One"}),
        )
        .await;
        let hub1_id = hub1["id"].as_str().unwrap().to_string();
        let (_, hub2) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner_chat),
            json!({"name": "Hub Two"}),
        )
        .await;
        let hub2_id = hub2["id"].as_str().unwrap().to_string();

        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&member_chat),
            json!({"code": hub1["invite_code"]}),
        )
        .await;

        let panel = admin_login(&app, "pol_owner").await;

        // Chat session cannot call any new admin endpoints.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/policy/preview",
                Some(&owner_chat),
                json!({})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/users/quota?q=pol",
                Some(&owner_chat),
                Value::Null
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        // Give @everyone in Hub One quota = 1 so member can create 1 server.
        let role_id: String =
            sqlx::query_scalar("SELECT id FROM guild_roles WHERE guild_id=? AND is_default=1")
                .bind(&hub1_id)
                .fetch_one(&s.db)
                .await
                .unwrap();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/admin/roles/{role_id}/quota"),
                Some(&panel),
                json!({"max_owned_servers": 1})
            )
            .await
            .0,
            StatusCode::OK
        );

        // Quota lookup explains every user's state without logging in as them.
        let (st, lookup) = call(
            &app,
            "GET",
            "/api/admin/users/quota?q=pol_",
            Some(&panel),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{lookup}");
        let users = lookup["users"].as_array().unwrap();
        let u_owner = users.iter().find(|u| u["id"] == owner_id).unwrap();
        let u_member = users.iter().find(|u| u["id"] == member_id).unwrap();
        let u_outsider = users.iter().find(|u| u["id"] == outsider_id).unwrap();
        assert_eq!(u_owner["is_instance_owner"], true);
        assert_eq!(u_owner["can_create_servers"], true);
        assert_eq!(u_member["can_create_servers"], true);
        assert_eq!(u_member["max_owned_servers"], 1);
        assert_eq!(u_outsider["is_hub_member"], false);
        assert_eq!(u_outsider["can_create_servers"], false);

        // Preview switching Hub to Hub Two (where member is NOT a member) & lowering limits.
        let (st, preview) = call(
            &app,
            "POST",
            "/api/admin/policy/preview",
            Some(&panel),
            json!({
                "primary_guild_id": hub2_id,
                "max_channels_per_guild": 1,
                "max_members_per_guild": 1
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{preview}");
        assert!(preview["exceeding"]["channels"].as_i64().unwrap() >= 2);
        assert_eq!(preview["exceeding"]["members"], 1);
        assert_eq!(preview["hub_change"]["new_hub_id"], hub2_id);
        assert_eq!(preview["hub_change"]["changed_users"], 1);
        assert_eq!(preview["hub_change"]["lost_creation"], 1);

        // Combined invalid policy update must reject atomically with zero partial change.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&panel),
                json!({
                    "registration_mode": "closed",
                    "max_upload_mb": 999
                })
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let (_, ov) = call(
            &app,
            "GET",
            "/api/admin/overview",
            Some(&panel),
            Value::Null,
        )
        .await;
        assert_eq!(ov["settings"]["registration_mode"], "open");

        // Guild owner can manage their Primary Hub directly via normal chat API (standard guild RBAC),
        // while instance-level deletion protection & stale panel checks still apply.
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/guilds/{hub1_id}"),
                Some(&owner_chat),
                json!({"name": "Hub One Renamed"})
            )
            .await
            .0,
            StatusCode::OK
        );
        // Swap Primary Hub to Hub Two -> Hub Two is now the active Primary Hub and Hub One is normal.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&panel),
                json!({"primary_guild_id": hub2_id})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/guilds/{hub2_id}"),
                Some(&owner_chat),
                json!({"name": "Hub Two Renamed"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/guilds/{hub1_id}"),
                Some(&owner_chat),
                json!({"name": "Normal One"})
            )
            .await
            .0,
            StatusCode::OK
        );
        // Stale panel call targeting old Hub One must fail with 409 Conflict.
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/admin/hub/guilds/{hub1_id}"),
                Some(&panel),
                json!({"name": "Stale"})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn route_preview_sessions_events_and_instance_owner_transfer() {
        let s = test_state().await;
        let app = router(s.clone());
        let (owner_chat, owner_id) = register(&app, "adm_owner").await;
        let (_new_chat, new_owner_id) = register(&app, "adm_successor").await;
        let (_, hub) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner_chat),
            json!({"name": "VoiceHub"}),
        )
        .await;
        let hub_id = hub["id"].as_str().unwrap().to_string();
        let voice_cid: String =
            sqlx::query_scalar("SELECT id FROM channels WHERE guild_id=? AND kind='voice' LIMIT 1")
                .bind(&hub_id)
                .fetch_one(&s.db)
                .await
                .unwrap();

        let panel1 = admin_login(&app, "adm_owner").await;
        let panel2 = admin_login(&app, "adm_owner").await;

        // Route preview shows no active room, default next destination, and no picker for single backend.
        let (st, rp) = call(
            &app,
            "GET",
            &format!("/api/admin/channels/{voice_cid}/route-preview"),
            Some(&panel1),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rp}");
        assert!(rp["active_room"].is_null());
        assert_eq!(rp["next_default"], "default");
        assert_eq!(rp["shows_picker"], false);
        assert_eq!(rp["destinations"][0]["id"], "default");
        assert_eq!(rp["destinations"][0]["selectable_next"], true);

        // Pin an active room -> active_room is reported separately from next call destinations.
        s.config
            .media
            .assign(&s.db, &voice_cid, true, None)
            .await
            .unwrap();
        let (_, rp2) = call(
            &app,
            "GET",
            &format!("/api/admin/channels/{voice_cid}/route-preview"),
            Some(&panel1),
            Value::Null,
        )
        .await;
        assert_eq!(rp2["active_room"]["backend_id"], "default");

        // Sessions list shows 2 sessions (never leaking raw tokens) and revokes the other one.
        let (st, sess) = call(
            &app,
            "GET",
            "/api/admin/sessions",
            Some(&panel1),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(sess["sessions"].as_array().unwrap().len(), 2);
        assert!(!sess.to_string().contains(&panel1));
        assert!(!sess.to_string().contains(&panel2));
        let (st, rev) = call(
            &app,
            "DELETE",
            "/api/admin/sessions",
            Some(&panel1),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rev["revoked"], 1);
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/overview",
                Some(&panel2),
                Value::Null
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/overview",
                Some(&panel1),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );

        // Audit search filters by action and query.
        let (st, ev) = call(
            &app,
            "GET",
            "/api/admin/events?action=admin.sessions_revoked",
            Some(&panel1),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ev["events"].as_array().unwrap().len(), 1);

        // Transfer installation ownership requires confirmation & reason, invalidates old sessions, keeps Hub owner intact.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/instance-owner",
                Some(&panel1),
                json!({
                    "target_user_id": new_owner_id,
                    "password": "wrong-password",
                    "reason": "handover"
                })
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, xfer) = call(
            &app,
            "POST",
            "/api/admin/instance-owner",
            Some(&panel1),
            json!({
                "target_user_id": new_owner_id,
                "password": "password123",
                "reason": "operator handover"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{xfer}");
        // Old panel session is immediately invalidated and old owner can no longer sign in.
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/overview",
                Some(&panel1),
                Value::Null
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({"username": "adm_owner", "password": "password123"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        // New owner can sign in, Hub owner is still old owner, and audit event has no password!
        let new_panel = admin_login(&app, "adm_successor").await;
        let (_, ov) = call(
            &app,
            "GET",
            "/api/admin/overview",
            Some(&new_panel),
            Value::Null,
        )
        .await;
        assert_eq!(ov["settings"]["instance_owner_id"], new_owner_id);
        assert_eq!(ov["hub"]["owner_id"], owner_id);
        let (_, ev2) = call(
            &app,
            "GET",
            "/api/admin/events?action=instance.owner_transfer",
            Some(&new_panel),
            Value::Null,
        )
        .await;
        assert_eq!(ev2["events"].as_array().unwrap().len(), 1);
        assert!(!ev2.to_string().contains("password123"));
    }

    #[tokio::test]
    async fn hybrid_panel_grant_and_revoke_require_confirmation_and_audit() {
        let mut s = test_state().await;
        let temp = std::env::temp_dir().join(format!("tiscord-hy-admin-{}", new_id()));
        std::fs::create_dir_all(&temp).unwrap();
        let cred = temp.join("edge1.env");
        std::fs::write(
            &cred,
            "LIVEKIT_API_KEY=edge_key\nLIVEKIT_API_SECRET=0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();
        let reg = temp.join("media.json");
        std::fs::write(
            &reg,
            json!([{
                "id": "ir-edge",
                "region": "Tehran",
                "public_url": "wss://ir.example.com/",
                "control_url": "https://ir.example.com/",
                "credential_ref": "edge1",
                "status": "active",
                "capabilities": ["guild_voice"],
                "max_rooms": 4,
                "channels": []
            }])
            .to_string(),
        )
        .unwrap();
        s.config.media.load(&reg).unwrap();

        let app = router(s.clone());
        let (owner_chat, owner_id) = register(&app, "hy_owner").await;
        let (_, hub) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner_chat),
            json!({"name": "HybridHub"}),
        )
        .await;
        let hub_id = hub["id"].as_str().unwrap().to_string();
        let text_cid: String =
            sqlx::query_scalar("SELECT id FROM channels WHERE guild_id=? AND kind='text' LIMIT 1")
                .bind(&hub_id)
                .fetch_one(&s.db)
                .await
                .unwrap();

        // Register an active media peer row so hybrid::grant succeeds.
        let peer_kp = tiscord_crypto::generate_identity_keypair().unwrap();
        sqlx::query("INSERT INTO media_peers(backend, node, endpoint, public_key, protocol, updated) VALUES (?,?,?,?,1,?)")
            .bind("ir-edge").bind(new_id()).bind("wss://ir.example.com/").bind(&peer_kp.public_b64).bind(now())
            .execute(&s.db).await.unwrap();

        let panel = admin_login(&app, "hy_owner").await;
        let dev_kp = tiscord_crypto::generate_identity_keypair().unwrap();

        // Chat session rejected; wrong password rejected.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/hybrid/devices",
                Some(&owner_chat),
                json!({
                    "backend": "ir-edge", "channel_id": text_cid, "user_id": owner_id,
                    "public_key": dev_kp.public_b64, "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/hybrid/devices",
                Some(&panel),
                json!({
                    "backend": "ir-edge", "channel_id": text_cid, "user_id": owner_id,
                    "public_key": dev_kp.public_b64, "password": "wrong"
                })
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Valid grant succeeds and appears in GET /api/admin/hybrid.
        let (st, granted) = call(
            &app,
            "POST",
            "/api/admin/hybrid/devices",
            Some(&panel),
            json!({
                "backend": "ir-edge", "channel_id": text_cid, "user_id": owner_id,
                "public_key": dev_kp.public_b64, "password": "password123"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{granted}");
        let dev_id = granted["device"].as_str().unwrap().to_string();

        let (st, hy) = call(&app, "GET", "/api/admin/hybrid", Some(&panel), Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{hy}");
        assert_eq!(hy["rooms"][0]["backend"], "ir-edge");
        assert_eq!(hy["rooms"][0]["device_count"], 1);
        assert_eq!(hy["devices"][0]["id"], dev_id);
        assert_eq!(hy["devices"][0]["session_valid"], true);

        // Revoke removes device and records audit event.
        let (st, rev) = call(
            &app,
            "POST",
            &format!("/api/admin/hybrid/devices/{dev_id}/revoke"),
            Some(&panel),
            json!({
                "password": "password123",
                "reason": "lost laptop"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rev}");
        assert!(rev["note"].as_str().unwrap().contains("24 hours"));
        let (_, hy2) = call(&app, "GET", "/api/admin/hybrid", Some(&panel), Value::Null).await;
        assert_eq!(hy2["devices"].as_array().unwrap().len(), 0);
        let (_, ev) = call(
            &app,
            "GET",
            "/api/admin/events?action=hybrid.revoke",
            Some(&panel),
            Value::Null,
        )
        .await;
        assert_eq!(ev["events"].as_array().unwrap().len(), 1);
        assert!(!ev.to_string().contains("password123"));

        let _ = std::fs::remove_dir_all(temp);
    }

    #[tokio::test]
    async fn panel_rbac_roles_enforced_and_revocation_drops_sessions() {
        let s = test_state().await;
        let app = router(s.clone());
        let (owner_chat, owner_id) = register(&app, "rbac_owner").await;
        let (_pol_chat, pol_id) = register(&app, "rbac_policy").await;
        let (_op_chat, op_id) = register(&app, "rbac_op").await;
        let (_aud_chat, aud_id) = register(&app, "rbac_auditor").await;
        let (_, hub) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner_chat),
            json!({"name": "RbacHub"}),
        )
        .await;
        let hub_id = hub["id"].as_str().unwrap().to_string();

        let owner_tok = admin_login(&app, "rbac_owner").await;

        // Enroll one standalone host for operator scoping tests.
        let (_, enrolled) = call(
            &app,
            "POST",
            "/api/admin/hosts",
            Some(&owner_tok),
            json!({
                "name": "MainHost", "role": "standalone", "password": "password123"
            }),
        )
        .await;
        let host_id = enrolled["id"].as_str().unwrap().to_string();
        let code = enrolled["code"].as_str().unwrap().to_string();
        let key = "e".repeat(64);
        let rev_a = "1".repeat(40);
        let rev_b = "2".repeat(40);
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/agent/{host_id}"),
                Some(&code),
                json!({
                    "key": key, "role": "standalone", "revision": rev_a, "approved": rev_b
                })
            )
            .await
            .0,
            StatusCode::OK
        );

        // Non-panel users cannot log into the panel.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({"username": "rbac_policy", "password": "password123"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        // Grant PolicyAdmin, Operator (scoped to host_id), and Auditor.
        for (uid, role, hosts) in [
            (&pol_id, "policy_admin", json!([])),
            (&op_id, "operator", json!([host_id])),
            (&aud_id, "auditor", json!([])),
        ] {
            let (st, res) = call(
                &app,
                "POST",
                "/api/admin/members",
                Some(&owner_tok),
                json!({
                    "user_id": uid, "role": role, "allowed_hosts": hosts,
                    "reason": "initial team", "password": "password123"
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{role}: {res}");
        }

        // Cannot revoke the installation owner.
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/members/{owner_id}/revoke"),
                Some(&owner_tok),
                json!({
                    "reason": "nope", "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        let pol_tok = admin_login(&app, "rbac_policy").await;
        let op_tok = admin_login(&app, "rbac_op").await;
        let aud_tok = admin_login(&app, "rbac_auditor").await;

        // PolicyAdmin can update policy & Hub, but CANNOT touch node identity, host enrollment, or admin members.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&pol_tok),
                json!({"max_upload_mb": 12})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/admin/hub/guilds/{hub_id}"),
                Some(&pol_tok),
                json!({"name": "RbacHub2"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                "/api/admin/node",
                Some(&pol_tok),
                json!({"name": "No"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/hosts",
                Some(&pol_tok),
                json!({"name": "No", "role": "replica", "password": "password123"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(call(&app, "POST", "/api/admin/members", Some(&pol_tok), json!({"user_id": aud_id, "role": "auditor", "reason": "no", "password": "password123"})).await.0, StatusCode::FORBIDDEN);

        // Auditor is strictly read-only: can read overview & events, CANNOT write anything or access Hub management.
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/overview",
                Some(&aud_tok),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/events",
                Some(&aud_tok),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&aud_tok),
                json!({"max_upload_mb": 5})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("/api/admin/hub/guilds/{hub_id}/invites"),
                Some(&aud_tok),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Operator can schedule & cancel a same-role update on their allowed host,
        // CANNOT run a role transition (standalone->primary) or mutate policy/Hub.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&op_tok),
                json!({"max_upload_mb": 7})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let role_change_id = new_id();
        assert_eq!(call(&app, "POST", "/api/admin/jobs", Some(&op_tok), json!({
            "id": role_change_id, "host": host_id, "source_role": "standalone", "target_role": "primary",
            "source_rev": rev_a, "target_rev": rev_b, "component": "all", "reason": "promote", "password": "password123"
        })).await.0, StatusCode::FORBIDDEN);
        let job_id = new_id();
        let (st, job) = call(&app, "POST", "/api/admin/jobs", Some(&op_tok), json!({
            "id": job_id, "host": host_id, "source_role": "standalone", "target_role": "standalone",
            "source_rev": rev_a, "target_rev": rev_b, "component": "web", "reason": "ui patch", "password": "password123"
        })).await;
        assert_eq!(st, StatusCode::OK, "{job}");
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/jobs/{job_id}/close"),
                Some(&op_tok),
                json!({
                    "status": "draining", "reason": "cancel test", "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::OK
        );

        // Revoking Operator immediately drops their active session and blocks re-login.
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/members/{op_id}/revoke"),
                Some(&owner_tok),
                json!({
                    "reason": "offboarded", "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/admin/overview",
                Some(&op_tok),
                Value::Null
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({"username": "rbac_op", "password": "password123"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn panel_totp_2fa_lifecycle_replay_and_owner_recovery() {
        let s = test_state().await;
        let app = router(s.clone());
        register(&app, "totp_owner").await;
        let (_aud_chat, aud_id) = register(&app, "totp_auditor").await;
        let owner_tok = admin_login(&app, "totp_owner").await;

        assert_eq!(
            call(&app, "POST", "/api/admin/members", Some(&owner_tok), json!({
                "user_id": aud_id, "role": "auditor", "reason": "audit", "password": "password123"
            })).await.0,
            StatusCode::OK
        );
        let aud_tok = admin_login(&app, "totp_auditor").await;

        // Setup 2FA for auditor and enable it with a live TOTP code.
        let (st, setup) = call(
            &app,
            "POST",
            "/api/admin/2fa/setup",
            Some(&aud_tok),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{setup}");
        assert!(
            setup["otpauth_uri"]
                .as_str()
                .unwrap()
                .starts_with("otpauth://totp/")
        );

        // Decrypt the stored secret directly in test to compute valid step codes.
        let (ct, nonce): (String, String) =
            sqlx::query_as("SELECT secret_ct, secret_nonce FROM admin_totp WHERE user_id=?")
                .bind(&aud_id)
                .fetch_one(&s.db)
                .await
                .unwrap();
        let raw_secret = totp::open_secret(&s.config.jwt_secret, &aud_id, &ct, &nonce).unwrap();
        // Wrong code fails to enable.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/2fa/enable",
                Some(&aud_tok),
                json!({
                    "code": "000000", "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // Use current_step to enable and current_step + 1 for login so crossing a 30s
        // boundary during Argon2 hashing still keeps both codes within the +/-1 step window.
        let current_step = (now() as u64) / totp::PERIOD;
        let enable_code = format!("{:06}", totp::hotp(&raw_secret, current_step));
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/2fa/enable",
                Some(&aud_tok),
                json!({
                    "code": enable_code, "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::OK
        );

        // Password login without TOTP returns 403 totp_required.
        let (st, err) = call(
            &app,
            "POST",
            "/api/admin/session",
            None,
            json!({
                "username": "totp_auditor", "password": "password123"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(err["error"], "totp_required");

        // Replaying enable_code is rejected; fresh current_step + 1 succeeds; replaying it is rejected!
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({
                    "username": "totp_auditor", "password": "password123", "totp": enable_code
                })
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let login_code = format!("{:06}", totp::hotp(&raw_secret, current_step + 1));
        let (st, ok_login) = call(
            &app,
            "POST",
            "/api/admin/session",
            None,
            json!({
                "username": "totp_auditor", "password": "password123", "totp": login_code
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ok_login}");
        assert_eq!(ok_login["role"], "auditor");
        assert_eq!(ok_login["totp_enabled"], true);
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({
                    "username": "totp_auditor", "password": "password123", "totp": login_code
                })
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        // Owner can reset a locked-out member's 2FA with reason + confirmation.
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/members/{aud_id}/reset-2fa"),
                Some(&owner_tok),
                json!({
                    "reason": "lost phone", "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::OK
        );
        // Auditor can sign in with password again after reset.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({
                    "username": "totp_auditor", "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::OK
        );

        // Also verify Owner with 2FA enabled can still recover via host console code!
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/2fa/setup",
                Some(&owner_tok),
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (oct, ononce): (String, String) = sqlx::query_as("SELECT secret_ct, secret_nonce FROM admin_totp WHERE user_id=(SELECT instance_owner_id FROM app_settings WHERE id=1)")
            .fetch_one(&s.db).await.unwrap();
        let owner_id: String =
            sqlx::query_scalar("SELECT instance_owner_id FROM app_settings WHERE id=1")
                .fetch_one(&s.db)
                .await
                .unwrap();
        let owner_secret =
            totp::open_secret(&s.config.jwt_secret, &owner_id, &oct, &ononce).unwrap();
        let owner_code = format!(
            "{:06}",
            totp::hotp(&owner_secret, (now() as u64) / totp::PERIOD)
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/2fa/enable",
                Some(&owner_tok),
                json!({
                    "code": owner_code, "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/admin/session",
                None,
                json!({"username": "totp_owner", "password": "password123"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let console = issue_code(&s.db).await.unwrap();
        let (st, recovered) = call(
            &app,
            "POST",
            "/api/admin/session",
            None,
            json!({"code": console}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{recovered}");
        assert_eq!(recovered["recovery"], true);
    }

    #[tokio::test]
    async fn telemetry_restart_safe_budget_autoblock_recovery_and_alerts() {
        let mut s = test_state().await;
        let temp = std::env::temp_dir().join(format!("tiscord-budget-{}", new_id()));
        std::fs::create_dir_all(&temp).unwrap();
        let cred = temp.join("edge_b.env");
        std::fs::write(
            &cred,
            "LIVEKIT_API_KEY=edge_b_key\nLIVEKIT_API_SECRET=0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();

        let app_setup = router(s.clone());
        let (owner_chat, _) = register(&app_setup, "bud_owner").await;
        let (_aud_chat, aud_id) = register(&app_setup, "bud_auditor").await;
        let (_, hub) = call(
            &app_setup,
            "POST",
            "/api/guilds",
            Some(&owner_chat),
            json!({"name": "BudgetHub"}),
        )
        .await;
        let hub_id = hub["id"].as_str().unwrap().to_string();
        let voice_cid: String =
            sqlx::query_scalar("SELECT id FROM channels WHERE guild_id=? AND kind='voice' LIMIT 1")
                .bind(&hub_id)
                .fetch_one(&s.db)
                .await
                .unwrap();

        let reg = temp.join("media.json");
        std::fs::write(
            &reg,
            json!([{
                "id": "ir-budget",
                "region": "Tehran",
                "public_url": "wss://ir-b.example.com/",
                "control_url": "https://ir-b.example.com/",
                "credential_ref": "edge_b",
                "status": "active",
                "capabilities": ["guild_voice"],
                "max_rooms": 4,
                "channels": [voice_cid]
            }])
            .to_string(),
        )
        .unwrap();
        s.config.media.load(&reg).unwrap();
        let app = router(s.clone());

        let panel = admin_login(&app, "bud_owner").await;
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/admin/channels/{voice_cid}/regions"),
                Some(&panel),
                json!({"voice_backends": ["ir-budget"]})
            )
            .await
            .0,
            StatusCode::OK
        );

        // Enroll regional edge host and send heartbeats with telemetry + restart counter drop.
        let (_, enrolled) = call(&app, "POST", "/api/admin/hosts", Some(&panel), json!({
            "name": "Tehran-1", "role": "edge", "backend": "ir-budget", "password": "password123"
        })).await;
        let host_id = enrolled["id"].as_str().unwrap().to_string();
        let code = enrolled["code"].as_str().unwrap().to_string();
        let key = "f".repeat(64);
        let rev = "3".repeat(40);
        let agent_url = format!("/api/agent/{host_id}");

        // Heartbeat 1 (enrollment + baseline traffic counter 500 MB + low disk + unhealthy service).
        assert_eq!(
            call(
                &app,
                "POST",
                &agent_url,
                Some(&code),
                json!({
                    "key": key, "role": "edge", "revision": rev, "approved": "",
                    "telemetry": {
                        "disk_free_bytes": 1_000_000_000u64,
                        "disk_total_bytes": 20_000_000_000u64,
                        "mem_avail_bytes": 500_000_000u64,
                        "mem_total_bytes": 2_000_000_000u64,
                        "load_1m": 0.42,
                        "services": [{"name": "livekit", "state": "restarting"}],
                        "traffic_bytes": 500_000_000u64
                    }
                })
            )
            .await
            .0,
            StatusCode::OK
        );
        // Heartbeat 2 (+1 GiB).
        assert_eq!(
            call(
                &app,
                "POST",
                &agent_url,
                Some(&key),
                json!({
                    "role": "edge", "revision": rev, "approved": "",
                    "telemetry": { "traffic_bytes": 1_573_741_824u64 }
                })
            )
            .await
            .0,
            StatusCode::OK
        );
        // Heartbeat 3 (host restarted, counter dropped to 0.5 GiB -> restart-safe sum = 1.5 GiB).
        assert_eq!(
            call(
                &app,
                "POST",
                &agent_url,
                Some(&key),
                json!({
                    "role": "edge", "revision": rev, "approved": "",
                    "telemetry": { "traffic_bytes": 536_870_912u64 }
                })
            )
            .await
            .0,
            StatusCode::OK
        );

        // Configure 1.0 GB budget with auto_block enabled.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/budgets/ir-budget",
                Some(&panel),
                json!({
                    "monthly_limit_gb": 1.0, "warn_pct": 80, "hard_pct": 100, "auto_block": true
                })
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, buds) = call(&app, "GET", "/api/admin/budgets", Some(&panel), Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{buds}");
        assert!(buds["budgets"][0]["estimated_gb"].as_f64().unwrap() >= 1.49);

        // Route preview marks ir-budget unavailable due to budget, and media::assign rejects new rooms on it!
        let (_, rp) = call(
            &app,
            "GET",
            &format!("/api/admin/channels/{voice_cid}/route-preview"),
            Some(&panel),
            Value::Null,
        )
        .await;
        let reg_dest = rp["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == "ir-budget")
            .unwrap();
        assert_eq!(reg_dest["selectable_next"], false);
        assert!(reg_dest["reason"].as_str().unwrap().contains("budget"));
        assert!(
            s.config
                .media
                .assign(&s.db, &voice_cid, true, Some("ir-budget"))
                .await
                .is_err()
        );
        // Default primary backend still works!
        assert!(
            s.config
                .media
                .assign(&s.db, &voice_cid, true, None)
                .await
                .is_ok()
        );

        // Alerts report budget_hard.
        let (_, al) = call(&app, "GET", "/api/admin/alerts", Some(&panel), Value::Null).await;
        assert!(
            al["alerts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["code"] == "budget_hard")
        );

        // Record backup and restore test drill; Auditor cannot record.
        assert_eq!(
            call(&app, "POST", "/api/admin/members", Some(&panel), json!({
                "user_id": aud_id, "role": "auditor", "reason": "view", "password": "password123"
            })).await.0,
            StatusCode::OK
        );
        let aud_tok = admin_login(&app, "bud_auditor").await;
        assert_eq!(
            call(&app, "POST", "/api/admin/recovery", Some(&aud_tok), json!({
                "kind": "restore_test", "target_location": "s3://eu", "verified_files": true, "duration_secs": 45, "ok": true
            })).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "POST", "/api/admin/recovery", Some(&panel), json!({
                "kind": "backup", "host_id": host_id, "target_location": "/opt/tiscord/backup.tar.gz",
                "verified_files": true, "duration_secs": 18, "ok": true, "notes": "nightly"
            })).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "POST", "/api/admin/recovery", Some(&panel), json!({
                "kind": "restore_test", "target_location": "staging-eu-1",
                "verified_files": true, "duration_secs": 62, "ok": true, "notes": "full restore ok"
            })).await.0,
            StatusCode::OK
        );
        let (st, rec) = call(
            &app,
            "GET",
            "/api/admin/recovery",
            Some(&aud_tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rec}");
        assert_eq!(rec["last_backup"]["duration_secs"], 18);
        assert_eq!(rec["last_restore_test"]["target_location"], "staging-eu-1");
        assert_eq!(rec["last_restore_test"]["verified_files"], true);

        let _ = std::fs::remove_dir_all(temp);
    }
}
