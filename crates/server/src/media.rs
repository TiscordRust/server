//! Operator-configured LiveKit endpoints and durable guild voice assignments.
use std::{collections::HashMap, fs, path::Path, sync::Arc};

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicI64, Ordering};
mod managed;
pub(crate) use managed::{check_node, delete_node, list_nodes, save_node};
use sqlx::SqlitePool;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    new_id, now,
};

pub const DEFAULT: &str = "default";
pub const TOKEN_TTL: u64 = 3600;

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Active,
    Draining,
    Disabled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    region: String,
    public_url: String,
    control_url: String,
    credential_ref: String,
    status: Status,
    capabilities: Vec<String>,
    max_rooms: u32,
    #[serde(default)]
    channels: Vec<String>,
}

#[derive(Clone)]
pub struct Backend {
    pub id: String,
    country: String,
    // Zero means unchecked legacy/dev configuration. -1 is pending. Other values
    // encode the last probe time, negative on failure.
    probe: Arc<AtomicI64>,
    webhook: Arc<AtomicI64>,
    pub region: String,
    pub public_url: String,
    pub control_url: String,
    pub key: String,
    pub secret: String,
    status: Status,
    max_rooms: u32,
}

#[derive(Clone)]
pub struct Registry {
    pub default: Backend,
    pub last_default_webhook: Arc<std::sync::atomic::AtomicI64>,
    pub(crate) changes: Arc<tokio::sync::RwLock<()>>,
    managed: Arc<std::sync::RwLock<HashMap<String, Backend>>>,
    extras: Arc<HashMap<String, Backend>>,
    routes: Arc<HashMap<String, Vec<String>>>,
}

pub(crate) fn valid_origin(raw: &str, scheme: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|url| {
        url.scheme() == scheme
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/"
    })
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Backend {
    pub fn audio_only(&self) -> bool {
        self.id != DEFAULT
    }

    pub fn healthy(&self) -> bool {
        let checked = self.probe.load(Ordering::Relaxed);
        checked == 0 || checked >= now() - 60
    }

    pub fn received_webhook(&self) {
        self.webhook.store(now(), Ordering::Relaxed);
    }

    pub fn status_label(&self) -> &'static str {
        match self.status {
            Status::Active => "Active",
            Status::Draining => "Draining",
            Status::Disabled => "Disabled",
        }
    }

    pub fn is_active(&self) -> bool {
        self.status == Status::Active
    }

    pub fn max_rooms(&self) -> u32 {
        self.max_rooms
    }

    // A revoked binding must never revert to the pre-enrollment registry behavior.
    pub async fn require_trusted(&self, conn: &mut sqlx::SqliteConnection) -> ApiResult<()> {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM media_peers WHERE backend=? AND (revoked IS NOT NULL OR endpoint<>?))"
        ).bind(&self.id).bind(&self.public_url).fetch_one(conn).await?;
        if blocked {
            return Err(ApiError::Forbidden(
                "media peer revoked or endpoint changed",
            ));
        }
        Ok(())
    }

    // Discovery and token issuance share the same eligibility checks. Existing rooms
    // survive maintenance and capacity changes, but never move to another server.
    async fn blocked(
        &self,
        conn: &mut sqlx::SqliteConnection,
        pinned: bool,
    ) -> ApiResult<Option<&'static str>> {
        if self.status == Status::Disabled {
            return Ok(Some("Voice server disabled"));
        }
        if !self.healthy() {
            return Ok(Some("Voice server offline or checking"));
        }
        if self.id != DEFAULT {
            match self.require_trusted(conn).await {
                Err(ApiError::Forbidden(reason)) => return Ok(Some(reason)),
                other => other?,
            }
        }
        if pinned {
            return Ok(None);
        }
        if !self.is_active() {
            return Ok(Some("Draining for maintenance"));
        }
        let draining:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM host_jobs j JOIN managed_hosts h ON j.host=h.id WHERE h.backend=? AND j.closed IS NULL AND j.component!='web')")
            .bind(&self.id).fetch_one(&mut *conn).await?;
        if draining {
            return Ok(Some("backend draining for maintenance"));
        }
        if self.id != DEFAULT {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM regional_budgets WHERE backend=? AND period_month=? AND auto_block!=0 AND monthly_limit_gb>0 AND accumulated_bytes>=monthly_limit_gb*1073741824.0*max(hard_pct,1)/100.0)")
                .bind(&self.id).bind(crate::operations::current_month_utc(now())).fetch_one(&mut *conn).await?;
            if blocked {
                return Ok(Some("regional traffic budget reached"));
            }
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM voice_room_backends WHERE backend_id=?")
                    .bind(&self.id)
                    .fetch_one(&mut *conn)
                    .await?;
            if count >= i64::from(self.max_rooms) {
                return Ok(Some("Room capacity reached"));
            }
        }
        Ok(None)
    }

    pub async fn choice(
        &self,
        conn: &mut sqlx::SqliteConnection,
        pinned: bool,
    ) -> ApiResult<serde_json::Value> {
        let reason = self.blocked(conn, pinned).await?;
        let mut value = self.summary();
        value["available"] = serde_json::json!(reason.is_none());
        value["reason"] = serde_json::json!(reason);
        Ok(value)
    }

    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id, "region": self.region, "audio_only": self.audio_only(),
            "country": self.country, "available": self.is_active() && self.healthy()
        })
    }
}

// Only explicitly external installations consume the encrypted panel settings.
// Never combine a key from one source with another operator's endpoint.
pub async fn configure(db: &SqlitePool, config: &mut crate::config::Config) -> Result<(), String> {
    match crate::config::media_mode().as_str() {
        "external" => configure_external(db, config).await?,
        "local" => {}
        _ => return Err("TISCORD_MEDIA_MODE must be local or external".into()),
    }
    if let Some(path) = std::env::var_os("TISCORD_MEDIA_REGISTRY") {
        config.media.load(Path::new(&path))?;
    }
    config.media.load_managed(db, config).await?;
    Ok(())
}

pub const EXTERNAL_KEYS: [&str; 4] = [
    "LIVEKIT_URL",
    "LIVEKIT_HTTP_URL",
    "LIVEKIT_API_KEY",
    "LIVEKIT_API_SECRET",
];

pub(crate) async fn configure_external(
    db: &SqlitePool,
    config: &mut crate::config::Config,
) -> Result<(), String> {
    let keys = EXTERNAL_KEYS;
    let overrides = crate::runtime_config::load_overrides(db, config)
        .await
        .map_err(|_| "cannot read voice settings")?;
    let panel = keys.iter().any(|key| overrides.contains_key(*key));
    let values = keys.map(|key| {
        if panel {
            overrides
                .get(key)
                .map(|row| row.0.clone())
                .unwrap_or_default()
        } else {
            std::env::var(key).unwrap_or_default()
        }
    });
    config.media = Registry::external(
        values,
        config
            .node_region
            .clone()
            .unwrap_or_else(|| "external".into()),
    );
    if !config.media.default.is_active() {
        tracing::warn!(
            "Voice disabled: configure the four external LiveKit settings and restart the API"
        );
    }
    Ok(())
}

impl Registry {
    pub(crate) fn external([url, control, key, secret]: [String; 4], region: String) -> Self {
        if valid_origin(&url, "wss")
            && valid_origin(&control, "https")
            && valid_name(&key)
            && key != "devkey"
            && secret.len() >= 32
            && secret != "devsecretdevsecretdevsecretdevsecret"
        {
            return Self::new(url, control, key, secret, region);
        }
        let mut registry = Self::new(
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            region,
        );
        registry.default.status = Status::Disabled;
        registry
    }

    pub fn require_default(&self) -> ApiResult<()> {
        if self.default.is_active() {
            Ok(())
        } else {
            Err(ApiError::ServiceUnavailable(
                "No default voice server configured",
            ))
        }
    }

    pub fn new(
        public_url: String,
        control_url: String,
        key: String,
        secret: String,
        region: String,
    ) -> Self {
        Self {
            last_default_webhook: Default::default(),
            default: Backend {
                id: DEFAULT.into(),
                country: String::new(),
                probe: Default::default(),
                webhook: Default::default(),
                region,
                public_url,
                control_url,
                key,
                secret,
                status: Status::Active,
                max_rooms: u32::MAX,
            },
            changes: Default::default(),
            managed: Default::default(),
            extras: Default::default(),
            routes: Default::default(),
        }
    }

    pub fn load(&mut self, path: &Path) -> Result<(), &'static str> {
        let data = fs::read(path).map_err(|_| "cannot read media registry")?;
        let entries: Vec<Entry> =
            serde_json::from_slice(&data).map_err(|_| "invalid media registry JSON")?;
        let mut extras = HashMap::<String, Backend>::new();
        let mut routes = HashMap::<String, Vec<String>>::new();
        for e in entries {
            if !valid_name(&e.id)
                || e.id == DEFAULT
                || extras.contains_key(&e.id)
                || e.region.trim().is_empty()
                || !valid_name(&e.credential_ref)
                || !valid_origin(&e.public_url, "wss")
                || !valid_origin(&e.control_url, "https")
                || e.max_rooms == 0
                || e.capabilities != ["guild_voice"]
            {
                return Err("invalid or duplicate media backend");
            }
            let file = path.with_file_name(format!("{}.env", e.credential_ref));
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&file) {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    tracing::warn!(
                        "media credential file {} is accessible to group/other; recommend chmod 600",
                        file.display()
                    );
                }
            }
            let credentials =
                fs::read_to_string(file).map_err(|_| "missing media credential file")?;
            let mut key = None;
            let mut secret = None;
            for line in credentials.lines() {
                match line.split_once('=') {
                    Some(("LIVEKIT_API_KEY", value)) if key.is_none() => key = Some(value),
                    Some(("LIVEKIT_API_SECRET", value)) if secret.is_none() => secret = Some(value),
                    _ => return Err("expected only the two LiveKit credential fields"),
                }
            }
            let key = key.ok_or("missing LiveKit key")?;
            let secret = secret.ok_or("missing LiveKit secret")?;
            let norm_pub = e.public_url.trim_end_matches('/');
            let norm_ctl = e.control_url.trim_end_matches('/');
            if key.is_empty()
                || secret.len() < 32
                || extras.values().chain([&self.default]).any(|b| {
                    b.key == key
                        || b.secret == secret
                        || b.public_url.trim_end_matches('/') == norm_pub
                        || b.control_url.trim_end_matches('/') == norm_ctl
                })
            {
                return Err("media backends require unique credentials and endpoints");
            }
            for channel in e.channels {
                if !valid_name(&channel)
                    || routes.get(&channel).is_some_and(|ids| ids.contains(&e.id))
                {
                    return Err("invalid or duplicate voice channel route");
                }
                routes.entry(channel).or_default().push(e.id.clone());
            }
            extras.insert(
                e.id.clone(),
                Backend {
                    id: e.id,
                    country: String::new(),
                    probe: Default::default(),
                    webhook: Default::default(),
                    region: e.region,
                    public_url: e.public_url,
                    control_url: e.control_url,
                    key: key.into(),
                    secret: secret.into(),
                    status: e.status,
                    max_rooms: e.max_rooms,
                },
            );
        }
        self.extras = Arc::new(extras);
        self.routes = Arc::new(routes);
        Ok(())
    }

    pub fn backend(&self, id: &str) -> ApiResult<Backend> {
        if id == DEFAULT {
            self.require_default()?;
            return Ok(self.default.clone());
        }
        self.extras
            .get(id)
            .cloned()
            .or_else(|| self.managed.read().unwrap().get(id).cloned())
            .ok_or(ApiError::Conflict("assigned media backend unavailable"))
    }

    pub fn for_issuer(&self, issuer: &str) -> ApiResult<Backend> {
        self.extras
            .values()
            .chain([&self.default])
            .chain(self.managed.read().unwrap().values())
            .find(|b| !b.key.is_empty() && b.key == issuer)
            .cloned()
            .ok_or(ApiError::Unauthorized)
    }

    fn all(&self) -> Vec<Backend> {
        let mut backends: Vec<_> = self
            .extras
            .values()
            .chain(self.managed.read().unwrap().values())
            .cloned()
            .collect();
        backends.sort_by(|a, b| a.id.cmp(&b.id));
        backends.insert(0, self.default.clone());
        backends
    }

    pub fn inventory(&self) -> Vec<serde_json::Value> {
        self.all()
            .iter()
            .map(|b| {
                serde_json::json!({
                    "id":b.id, "region":b.region, "country":b.country, "status":b.status_label(),
                    "healthy":b.healthy() && b.status != Status::Disabled,
                    "capacity":(b.id != DEFAULT).then_some(b.max_rooms)
                })
            })
            .collect()
    }

    pub fn candidates(&self, channel: &str) -> Vec<String> {
        let mut ids = self.routes.get(channel).cloned().unwrap_or_default();
        ids.extend(self.managed.read().unwrap().keys().cloned());
        ids.sort();
        ids
    }

    pub async fn assign(
        &self,
        db: &SqlitePool,
        channel: &str,
        aware: bool,
        choice: Option<&str>,
    ) -> ApiResult<(Backend, String)> {
        let _guard = self.changes.read().await;
        // Acquire SQLite's writer lock before checking both the channel and the backend quota.
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        let existing: Option<(String, String)> = sqlx::query_as(
            "SELECT backend_id, room_name FROM voice_room_backends WHERE channel_id = ?",
        )
        .bind(channel)
        .fetch_optional(&mut *tx)
        .await?;
        let (backend, room) = if let Some((id, room)) = existing {
            let backend = self.backend(&id)?;
            if choice.is_some_and(|requested| requested != id) {
                return Err(ApiError::Conflict("room region changed, choose again"));
            }
            if !aware && id != DEFAULT {
                return Err(ApiError::Conflict(
                    "update the client to join this regional room",
                ));
            }
            if backend.status == Status::Disabled {
                return Err(ApiError::Conflict("assigned media backend disabled"));
            }
            sqlx::query("UPDATE voice_room_backends SET last_token_at = ? WHERE channel_id = ?")
                .bind(now())
                .bind(channel)
                .execute(&mut *tx)
                .await?;
            (backend, room)
        } else {
            let requested = choice.unwrap_or(DEFAULT);
            if requested == DEFAULT && regional_only(&mut tx, channel).await? {
                return Err(ApiError::Forbidden("choose a permitted voice region"));
            }
            if requested != DEFAULT {
                let allowed: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM voice_channel_backends WHERE channel_id=? AND backend_id=?)"
                ).bind(channel).bind(requested).fetch_one(&mut *tx).await?;
                if !aware || !allowed || !self.candidates(channel).iter().any(|id| id == requested)
                {
                    return Err(ApiError::Forbidden("voice region not allowed"));
                }
            }
            let backend = self.backend(requested)?;
            if let Some(reason) = backend.blocked(&mut tx, false).await? {
                if !backend.healthy() {
                    return Err(ApiError::ServiceUnavailable(reason));
                }
                return Err(ApiError::Conflict(reason));
            }
            // Unique incarnations prevent a delayed finish or a stale token from affecting a later room.
            let room = format!("voice-{channel}.{}", new_id());
            sqlx::query("INSERT INTO voice_room_backends(channel_id,backend_id,room_name,last_token_at) VALUES (?,?,?,?)")
                .bind(channel).bind(&backend.id).bind(&room).bind(now()).execute(&mut *tx).await?;
            (backend, room)
        };
        if !backend.healthy() {
            return Err(ApiError::ServiceUnavailable(
                "voice region offline, retry or select another permitted region",
            ));
        }
        if backend.id != DEFAULT {
            backend.require_trusted(&mut tx).await?;
        }
        tx.commit().await?;
        Ok((backend, room))
    }
}

pub async fn regional_only(conn: &mut sqlx::SqliteConnection, channel: &str) -> ApiResult<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM voice_regional_only WHERE channel_id=?)")
            .bind(channel)
            .fetch_one(conn)
            .await?,
    )
}

pub async fn current(s: &AppState, channel: &str) -> ApiResult<(Backend, String)> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT backend_id, room_name FROM voice_room_backends WHERE channel_id = ?",
    )
    .bind(channel)
    .fetch_optional(&s.db)
    .await?;
    match row {
        Some((id, room)) => Ok((s.config.media.backend(&id)?, room)),
        // Legacy rooms may have been running before the migration.
        None => Ok((s.config.media.backend(DEFAULT)?, format!("voice-{channel}"))),
    }
}

pub async fn release(
    db: &SqlitePool,
    backend: &str,
    room: &str,
    created_at: i64,
) -> ApiResult<bool> {
    let rows = if created_at > 0 {
        sqlx::query(
            "DELETE FROM voice_room_backends WHERE backend_id = ? AND room_name = ? AND last_token_at <= ?",
        )
        .bind(backend)
        .bind(room)
        .bind(created_at)
        .execute(db)
        .await?
        .rows_affected()
    } else {
        sqlx::query("DELETE FROM voice_room_backends WHERE backend_id = ? AND room_name = ?")
            .bind(backend)
            .bind(room)
            .execute(db)
            .await?
            .rows_affected()
    };
    Ok(rows == 1)
}

// A client may request a token but never connect. Reclaim such reservations after token expiry
// when the backend is removed, disabled, revoked, or RoomService confirms the room is empty.
async fn reap(s: &AppState) -> ApiResult<()> {
    let cutoff = now() - TOKEN_TTL as i64 - 60;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT backend_id, room_name FROM voice_room_backends WHERE last_token_at < ?",
    )
    .bind(cutoff)
    .fetch_all(&s.db)
    .await?;
    for (id, room) in rows {
        let should_release = match s.config.media.backend(&id) {
            Err(_) => true,
            Ok(backend) => {
                let untrusted = if backend.id != DEFAULT {
                    let mut conn = s.db.acquire().await?;
                    backend.require_trusted(&mut conn).await.is_err()
                } else {
                    false
                };
                if backend.status == Status::Disabled || untrusted {
                    true
                } else if let Some(client) = crate::livekit::client_for(&backend) {
                    client
                        .list_rooms(vec![room.clone()])
                        .await
                        .is_ok_and(|list| list.is_empty())
                } else {
                    false
                }
            }
        };
        if should_release {
            sqlx::query(
                "DELETE FROM voice_room_backends WHERE room_name = ? AND backend_id = ? AND last_token_at < ?",
            )
            .bind(room)
            .bind(id)
            .bind(cutoff)
            .execute(&s.db)
            .await?;
        }
    }
    Ok(())
}

pub fn spawn_reaper(s: AppState) {
    s.config.media.monitor();
    tokio::spawn(async move {
        loop {
            if let Err(e) = reap(&s).await {
                tracing::warn!("media route reconciliation failed: {e:?}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        }
    });
}

pub async fn evict(s: &AppState, channel: &str, user: &str) {
    match current(s, channel).await {
        Ok((backend, room)) => crate::livekit::remove_participant(&backend, &room, user).await,
        Err(e) => tracing::error!("failed to resolve voice eviction: {e:?}"),
    }
}

// Capture the route before the FK cascade. Never hold SQLite's write lock during an RPC.
pub async fn rooms_for_deletion(
    conn: &mut sqlx::SqliteConnection,
    guild: &str,
    channel: Option<&str>,
) -> ApiResult<Vec<(String, String, String)>> {
    Ok(sqlx::query_as(
        "SELECT c.id, r.backend_id, r.room_name FROM channels c JOIN voice_room_backends r ON r.channel_id=c.id
         WHERE c.guild_id=?1 AND (?2 IS NULL OR c.id=?2)"
    ).bind(guild).bind(channel).fetch_all(conn).await?)
}

pub async fn close_rooms(s: &AppState, rooms: Vec<(String, String, String)>) {
    let futs = rooms.into_iter().map(|(channel, id, room)| async move {
        s.hub.voice_leave_all_in_channel(&channel).await;
        if let Ok(backend) = s.config.media.backend(&id) {
            crate::livekit::delete_room(&backend, &room).await;
        }
    });
    futures_util::future::join_all(futs).await;
}

#[cfg(test)]
mod external_tests {
    use super::*;

    #[test]
    fn external_voice_fails_closed_until_configured() {
        let values = [
            "wss://voice.example.org".into(),
            "https://control.example.org".into(),
            "edge01".into(),
            "a".repeat(40),
        ];
        for i in 0..4 {
            let mut partial = values.clone();
            partial[i].clear();
            let registry = Registry::external(partial, "DE".into());
            assert!(matches!(
                registry.backend(DEFAULT),
                Err(ApiError::ServiceUnavailable(_))
            ));
            assert!(registry.for_issuer("").is_err());
            assert!(crate::livekit::client_for(&registry.default).is_none());
        }
        let registry = Registry::external(values.clone(), "DE".into());
        assert_eq!(registry.for_issuer("edge01").unwrap().public_url, values[0]);
        assert!(registry.require_default().is_ok());
        let mut insecure = values;
        insecure[1] = "http://control.example.org".into();
        assert!(
            Registry::external(insecure, "DE".into())
                .require_default()
                .is_err()
        );
    }
}
