//! A registered media peer can host one explicitly delegated outage room.
//! Device signatures survive forwarding. Replay uses the ordinary message handlers.
use crate::{
    AppState, api,
    error::{ApiError, ApiResult},
    new_id, now,
    roles::*,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use tiscord_crypto::{b64u_decode, b64u_encode, ed25519_verify_strict, sha256};

const LEASE: i64 = 86400;
const CHUNK: usize = 131072;
const MAX_FILE: i64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
pub struct Discovery {
    key: String,
}

/// A browser may pin only its own delegated endpoint, never a generic API mirror.
pub async fn discover(
    axum::extract::State(s): axum::extract::State<AppState>,
    crate::auth::AuthUser(user): crate::auth::AuthUser,
    axum::extract::Query(query): axum::extract::Query<Discovery>,
) -> ApiResult<axum::Json<Value>> {
    let absent = axum::Json(Value::Null);
    if s.authority.is_none() || query.key.len() != 43 {
        return Ok(absent);
    }
    #[derive(sqlx::FromRow)]
    struct Route {
        node_id: String,
        community_id: String,
        backend: String,
        endpoint: String,
        node: String,
        public_key: String,
        stream: String,
        channel: String,
        guild_id: String,
        device: String,
    }
    let row: Option<Route> = sqlx::query_as(
        "SELECT a.node_id,a.community_id,p.backend,p.endpoint,p.node,p.public_key,
                r.stream,r.channel,c.guild_id,d.id AS device
         FROM hybrid_devices d JOIN users u ON u.id=d.user_id AND u.session_version=d.version
         JOIN hybrid_rooms r ON r.backend=d.backend JOIN media_peers p ON p.backend=d.backend
         JOIN channels c ON c.id=r.channel JOIN guilds g ON g.id=c.guild_id
         CROSS JOIN app_settings a
         WHERE a.id=1 AND d.user_id=? AND d.public_key=? AND p.revoked IS NULL
           AND g.is_encrypted=0 AND c.kind='text'",
    )
    .bind(&user)
    .bind(&query.key)
    .fetch_optional(&s.db)
    .await?;
    let Some(r) = row else { return Ok(absent) };
    let Ok(backend) = s.config.media.backend(&r.backend) else {
        return Ok(absent);
    };
    if backend.public_url != r.endpoint || backend.summary()["available"] != true {
        return Ok(absent);
    }
    let permissions = effective_channel_permissions(&s, &r.guild_id, &r.channel, &user)
        .await?
        .unwrap_or(0);
    if !has_perm(permissions, PERM_VIEW_CHANNEL | PERM_SEND_MESSAGES)
        || check_not_timed_out(&s, &r.guild_id, &user).await.is_err()
        || crate::governance::check_verification_level(&s, &r.guild_id, &user, permissions)
            .await
            .is_err()
    {
        return Ok(absent);
    }
    Ok(axum::Json(json!({
        "primary":r.node_id,"community":r.community_id,"user":user,
        "endpoint":r.endpoint,"peer":r.node,"peerKey":r.public_key,
        "device":r.device,"stream":r.stream,"channel":r.channel,"region":backend.region,
        "expires":now()+LEASE
    })))
}

pub async fn grant(
    db: &mut SqliteConnection,
    backend: &str,
    channel: &str,
    voice: &str,
    user: &str,
    public: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    tiscord_crypto::ed25519_validate_public_key(public)
        .map_err(|_| "expected a valid Ed25519 public key")?;
    let voice = (voice != "-").then_some(voice);
    let version:Option<i64>=sqlx::query_scalar("SELECT u.session_version FROM users u
     JOIN guild_members m ON m.user_id=u.id JOIN guilds g ON g.id=m.guild_id
     JOIN channels c ON c.guild_id=g.id JOIN media_peers p ON p.backend=? AND p.revoked IS NULL
     WHERE c.id=? AND c.kind='text' AND u.id=? AND u.is_bot=0 AND g.is_encrypted=0
     AND (? IS NULL OR EXISTS (SELECT 1 FROM channels WHERE id=? AND kind='voice' AND guild_id=g.id))")
        .bind(backend).bind(channel).bind(user).bind(voice).bind(voice).fetch_optional(&mut *db).await?;
    let version = version.ok_or("active peer, plaintext channel and member required")?;
    sqlx::query("INSERT INTO hybrid_rooms(backend,stream,channel,voice) VALUES(?,?,?,?) ON CONFLICT(backend) DO NOTHING")
        .bind(backend).bind(new_id()).bind(channel).bind(voice).execute(&mut *db).await?;
    let device = new_id();
    let inserted=sqlx::query("INSERT INTO hybrid_devices SELECT ?,backend,?,?,? FROM hybrid_rooms
       WHERE backend=? AND channel=? AND voice IS ? AND (SELECT count(*) FROM hybrid_devices WHERE backend=?)<32")
        .bind(&device).bind(user).bind(version).bind(public).bind(backend).bind(channel).bind(voice).bind(backend).execute(db).await?;
    if inserted.rows_affected() != 1 {
        return Err("room mismatch or 32 device limit".into());
    }
    Ok(json!({"device":device,"channel":channel,"user":user}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    known: Option<String>,
    have: Option<Vec<String>>,
    event: Option<Forward>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forward {
    payload: String,
    signature: String,
    offset: Option<i64>,
    data: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    device: String,
    stream: String,
    id: String,
    kind: String,
    content: String,
    target: Option<String>,
    base: Option<i64>,
    file: Option<Upload>,
    #[serde(default)]
    issued: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    name: String,
    size: i64,
    hash: String,
}

#[derive(sqlx::FromRow)]
struct Room {
    stream: String,
    channel: String,
    guild_id: String,
    voice: Option<String>,
    head: i64,
    name: String,
    revision: i64,
}
#[derive(sqlx::FromRow)]
struct Device {
    id: String,
    user_id: String,
    username: String,
    public_key: String,
    muted: bool,
}
pub struct Commit {
    pub op: String,
    digest: String,
    device: String,
    key: String,
    revision: i64,
    target: Option<String>,
    base: Option<i64>,
    channel: String,
    user: String,
}
impl Commit {
    pub async fn record(&self, db: &mut SqliteConnection) -> ApiResult<()> {
        let saved=sqlx::query("INSERT OR IGNORE INTO hybrid_receipts SELECT ?,? FROM hybrid_devices d
         JOIN media_peers p ON p.backend=d.backend JOIN hybrid_rooms r ON r.backend=d.backend
         JOIN channels c ON c.id=r.channel JOIN guild_members m ON m.guild_id=c.guild_id AND m.user_id=d.user_id
         WHERE d.id=? AND d.user_id=? AND p.public_key=? AND p.revoked IS NULL AND r.channel=?
         AND coalesce(m.timed_out_until,0)<=? AND (SELECT revision FROM e2ee_policy)=?")
         .bind(&self.op).bind(&self.digest).bind(&self.device).bind(&self.user).bind(&self.key)
         .bind(&self.channel).bind(now()).bind(self.revision).execute(&mut *db).await?;
        if saved.rows_affected() != 1 {
            return Err(ApiError::Conflict("authorization changed or duplicate"));
        }
        if let Some(target) = &self.target {
            let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages m LEFT JOIN hybrid_marks h ON h.message=m.id
             WHERE m.id=? AND m.channel_id=? AND m.author_id=? AND m.encryption_version=0 AND coalesce(h.revision,0)=?)")
              .bind(target).bind(&self.channel).bind(&self.user).bind(self.base).fetch_one(&mut *db).await?;
            if !valid {
                return Err(ApiError::Conflict("message changed or deleted"));
            }
        }
        if self.target.is_none() {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE id=?)")
                    .bind(&self.op)
                    .fetch_one(&mut *db)
                    .await?;
            if exists {
                return Err(ApiError::Conflict("id reused"));
            }
        }
        sqlx::query("DELETE FROM hybrid_parts WHERE device=? AND digest=?")
            .bind(&self.device)
            .bind(&self.digest)
            .execute(db)
            .await?;
        Ok(())
    }
}

async fn access(s: &AppState, r: &Room, d: &Device) -> ApiResult<i64> {
    let p = effective_channel_permissions(s, &r.guild_id, &r.channel, &d.user_id)
        .await?
        .unwrap_or(0);
    if !has_perm(p, PERM_VIEW_CHANNEL | PERM_SEND_MESSAGES) {
        return Err(ApiError::Forbidden("channel access required"));
    }
    check_not_timed_out(s, &r.guild_id, &d.user_id).await?;
    crate::governance::check_verification_level(s, &r.guild_id, &d.user_id, p).await?;
    Ok(p)
}

async fn history(
    s: &AppState,
    backend: &str,
    r: &Room,
    known: Option<String>,
    have: Option<Vec<String>>,
) -> ApiResult<Value> {
    let devices: Vec<Device> = sqlx::query_as(
        "SELECT d.id,d.user_id,d.public_key,u.username,(m.server_muted OR m.server_deafened) AS muted
       FROM hybrid_devices d JOIN users u ON u.id=d.user_id AND u.session_version=d.version
       JOIN guild_members m ON m.user_id=d.user_id AND m.guild_id=? WHERE d.backend=?",
    )
    .bind(&r.guild_id)
    .bind(backend)
    .fetch_all(&s.db)
    .await?;
    let mut grants = Vec::new();
    let mut route = false;
    if let Some(v) = &r.voice {
        route=s.config.media.candidates(v).iter().any(|b|b==backend)
        && s.config.media.backend(backend)?.summary()["available"]==true
        && sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM voice_channel_backends b JOIN channels c ON c.id=b.channel_id
        WHERE channel_id=? AND backend_id=? AND c.password_hash IS NULL AND c.user_limit=0 AND c.guild_id=? AND c.kind='voice')")
        .bind(v).bind(backend).bind(&r.guild_id).fetch_one(&s.db).await?;
    }
    for d in devices {
        let p = match access(s, r, &d).await {
            Ok(p) => p,
            Err(ApiError::Forbidden(_)) => continue,
            Err(e) => return Err(e),
        };
        let voice = if let Some(v) = r.voice.as_ref().filter(|_| route && !d.muted) {
            has_perm(
                effective_channel_permissions(s, &r.guild_id, v, &d.user_id)
                    .await?
                    .unwrap_or(0),
                PERM_VIEW_CHANNEL | PERM_VOICE_CONNECT | PERM_VOICE_SPEAK,
            )
        } else {
            false
        };
        grants.push(json!({"device":d.id,"user":d.user_id,"name":d.username,"key":d.public_key,
            "voice":voice,"files":has_perm(p,PERM_ATTACH_FILES),"everyone":has_perm(p,PERM_MENTION_EVERYONE)}))
    }
    let cursor = format!("{}:{}", r.stream, r.head);
    let mut result = json!({"stream":r.stream,"channel":r.channel,"name":r.name,"cursor":cursor,
       "grants":grants,"until":now()+LEASE});
    if grants.is_empty() {
        result["messages"] = json!([]);
        result["cursor"] = Value::Null;
    } else if known.is_some() && known.as_deref() != Some(&cursor) && have.is_none() {
        // Request a cache index only on change. Healthy polls stay constant-size.
        result["need_index"] = json!(true);
    } else if known.as_deref() != Some(&cursor) {
        let have: std::collections::HashSet<_> =
            have.unwrap_or_default().into_iter().take(1000).collect();
        let rows:Vec<String>=sqlx::query_scalar("SELECT json_object('id',m.id,'user',m.author_id,'name',u.username,
            'text',m.content,'base',coalesce(h.revision,0),'at',m.created_at,'file',a.filename)
            FROM messages m JOIN users u ON u.id=m.author_id LEFT JOIN hybrid_marks h ON h.message=m.id
            LEFT JOIN attachments a ON a.id=m.attachment_id
            WHERE m.channel_id=? AND m.encryption_version=0 ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1000")
            .bind(&r.channel).fetch_all(&s.db).await?;
        result["messages"] = Value::Array(
            rows.into_iter()
                .rev()
                .map(|row| {
                    let hash = b64u_encode(&sha256(row.as_bytes()));
                    if have.contains(&hash) {
                        return Ok(Value::String(hash));
                    }
                    let mut message: Value = serde_json::from_str(&row)?;
                    message["hash"] = Value::String(hash);
                    Ok::<Value, serde_json::Error>(message)
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ApiError::Internal("hybrid history".into()))?,
        );
    }
    Ok(result)
}

async fn stage(
    s: &AppState,
    r: &Room,
    commit: &Commit,
    file: &Upload,
    f: &Forward,
) -> ApiResult<Result<String, i64>> {
    let inst_max = crate::governance::load_instance_settings(s)
        .await?
        .max_upload_mb
        .clamp(1, 50)
        * 1024
        * 1024;
    let max_file = MAX_FILE.min(inst_max);
    if !(1..=max_file).contains(&file.size)
        || file.name.is_empty()
        || file.name.len() > 128
        || file
            .name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '"'))
    {
        return Err(ApiError::BadRequest("invalid file"));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM hybrid_parts WHERE expires<?")
        .bind(now())
        .execute(&mut *tx)
        .await?;
    let mut pos: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(length(data)),0) FROM hybrid_parts WHERE device=? AND digest=?",
    )
    .bind(&commit.device)
    .bind(&commit.digest)
    .fetch_one(&mut *tx)
    .await?;
    if pos < file.size && f.offset == Some(pos) {
        let data = b64u_decode(f.data.as_deref().unwrap_or_default())
            .map_err(|_| ApiError::BadRequest("chunk"))?;
        if data.len() != CHUNK.min((file.size - pos) as usize) {
            return Err(ApiError::BadRequest("chunk length"));
        }
        let stored = sqlx::query(
            "INSERT INTO hybrid_parts SELECT ?,?,?,?,? WHERE
           (SELECT count(*) FROM hybrid_parts WHERE device=?)<128",
        )
        .bind(&commit.device)
        .bind(&commit.digest)
        .bind(pos)
        .bind(&data)
        .bind(now() + 86400)
        .bind(&commit.device)
        .execute(&mut *tx)
        .await?;
        if stored.rows_affected() != 1 {
            return Err(ApiError::Conflict("staging quota"));
        }
        pos += data.len() as i64;
    }
    tx.commit().await?;
    if pos != file.size {
        return Ok(Err(pos));
    }
    let chunks: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT data FROM hybrid_parts WHERE device=? AND digest=? ORDER BY pos",
    )
    .bind(&commit.device)
    .bind(&commit.digest)
    .fetch_all(&s.db)
    .await?;
    let data = chunks.concat();
    if data.len() as i64 != file.size || b64u_encode(&sha256(&data)) != file.hash {
        let _ = sqlx::query("DELETE FROM hybrid_parts WHERE device=? AND digest=?")
            .bind(&commit.device)
            .bind(&commit.digest)
            .execute(&s.db)
            .await;
        return Err(ApiError::BadRequest("digest mismatch"));
    }
    // Opaque download only. Never serve a peer-supplied MIME type inline.
    let id = new_id();
    let dir = std::path::Path::new(&s.config.upload_dir);
    let io = |e: std::io::Error| ApiError::Internal(e.to_string());
    tokio::fs::create_dir_all(dir).await.map_err(io)?;
    let path = dir.join(&id);
    tokio::fs::write(&path, data).await.map_err(io)?;
    tokio::fs::File::open(&path)
        .await
        .map_err(io)?
        .sync_all()
        .await
        .map_err(io)?;
    tokio::fs::File::open(dir)
        .await
        .map_err(io)?
        .sync_all()
        .await
        .map_err(io)?;
    let inserted = sqlx::query(
        "INSERT INTO attachments(id,uploader_id,filename,mime,size,scope,scope_id,created_at)
        VALUES(?,?,?,'application/octet-stream',?,'channel',?,?)",
    )
    .bind(&id)
    .bind(&commit.user)
    .bind(&file.name)
    .bind(file.size)
    .bind(&r.channel)
    .bind(now())
    .execute(&s.db)
    .await;
    if let Err(e) = inserted {
        let _ = tokio::fs::remove_file(path).await;
        return Err(e.into());
    }
    Ok(Ok(id))
}

async fn apply(s: &AppState, r: &Room, backend: &str, key: &str, f: Forward) -> ApiResult<Value> {
    let raw = b64u_decode(&f.payload).map_err(|_| ApiError::BadRequest("payload"))?;
    let e: Event = serde_json::from_slice(&raw).map_err(|_| ApiError::BadRequest("event"))?;
    let d:Device=sqlx::query_as("SELECT d.id,d.user_id,d.public_key,u.username,0 AS muted FROM hybrid_devices d
        JOIN users u ON u.id=d.user_id AND u.session_version=d.version WHERE d.backend=? AND d.id=?")
        .bind(backend).bind(&e.device).fetch_optional(&s.db).await?.ok_or(ApiError::Forbidden("device revoked"))?;
    ed25519_verify_strict(
        &d.public_key,
        format!("tiscord-hybrid-op-v1\n{}", f.payload).as_bytes(),
        &f.signature,
    )
    .map_err(|_| ApiError::Forbidden("device proof"))?;
    if e.stream != r.stream
        || uuid::Uuid::parse_str(&e.id).is_err()
        || e.content.len() > 4000
        || (e.kind == "create") != e.target.is_none()
        || (e.file.is_some() && e.kind != "create")
    {
        return Err(ApiError::BadRequest("invalid operation"));
    }
    if let Some(issued) = e.issued {
        let cur = now();
        if issued > cur + 300 || cur - issued > LEASE * 2 {
            return Err(ApiError::Conflict("expired operation"));
        }
    }
    let digest = b64u_encode(&sha256(&raw));
    let ack = json!({"status":"delivered","id":e.id,"digest":digest});
    let prior: Option<String> = sqlx::query_scalar("SELECT digest FROM hybrid_receipts WHERE op=?")
        .bind(&e.id)
        .fetch_optional(&s.db)
        .await?;
    if let Some(prior) = prior {
        if prior == digest {
            return Ok(ack);
        }
        return Err(ApiError::Conflict("id reused"));
    }
    if e.kind == "create" {
        let collides: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE id=?)")
            .bind(&e.id)
            .fetch_one(&s.db)
            .await?;
        if collides {
            return Err(ApiError::Conflict("id reused"));
        }
    }
    let p = access(s, r, &d).await?;
    let commit = Commit {
        op: e.id,
        digest,
        device: d.id,
        key: key.to_owned(),
        revision: r.revision,
        target: e.target.clone(),
        base: e.base,
        channel: r.channel.clone(),
        user: d.user_id.clone(),
    };
    let attachment = if let Some(file) = &e.file {
        if !has_perm(p, PERM_ATTACH_FILES) {
            return Err(ApiError::Forbidden("attachment denied"));
        }
        match stage(s, r, &commit, file, &f).await? {
            Ok(id) => Some(id),
            Err(offset) => return Ok(json!({"status":"partial","offset":offset})),
        }
    } else {
        None
    };
    let msg = serde_json::from_value(json!({"content":e.content,"attachment_id":attachment}))
        .map_err(|_| ApiError::BadRequest("message"))?;
    let ch = r.channel.clone();
    let res = match (e.kind.as_str(), e.target) {
        ("create", None) => api::post_message_inner(s, &d.user_id, ch, msg, Some(&commit))
            .await
            .map(|_| ()),
        ("edit", Some(id)) => api::edit_inner(s.clone(), d.user_id, ch, id, msg, Some(&commit))
            .await
            .map(|_| ()),
        ("delete", Some(id)) => api::delete_inner(s.clone(), d.user_id, ch, id, Some(&commit))
            .await
            .map(|_| ()),
        _ => Err(ApiError::BadRequest("operation")),
    };
    if let Err(err) = res {
        if let Some(ref att_id) = attachment {
            let _ = sqlx::query("DELETE FROM attachments WHERE id=?")
                .bind(att_id)
                .execute(&s.db)
                .await;
            let _ = tokio::fs::remove_file(std::path::Path::new(&s.config.upload_dir).join(att_id))
                .await;
        }
        if matches!(
            err,
            ApiError::Conflict(_)
                | ApiError::Forbidden(_)
                | ApiError::BadRequest(_)
                | ApiError::NotFound
        ) {
            let _ = sqlx::query("DELETE FROM hybrid_parts WHERE device=? AND digest=?")
                .bind(&commit.device)
                .bind(&commit.digest)
                .execute(&s.db)
                .await;
        }
        return Err(err);
    }
    Ok(ack)
}

pub async fn handle(s: &AppState, backend: &str, key: &str, request: Request) -> ApiResult<Value> {
    let room:Option<Room>=sqlx::query_as("SELECT r.stream,r.channel,c.guild_id,r.voice,r.head,c.name,e.revision FROM hybrid_rooms r
        JOIN channels c ON c.id=r.channel JOIN guilds g ON g.id=c.guild_id JOIN media_peers p ON p.backend=r.backend
        CROSS JOIN e2ee_policy e WHERE r.backend=? AND p.public_key=? AND p.revoked IS NULL AND c.kind='text' AND g.is_encrypted=0")
        .bind(backend).bind(key).fetch_optional(&s.db).await?;
    let Some(r) = room else {
        return Ok(json!({"disabled":true}));
    };
    if let Some(f) = request.event {
        return match apply(s, &r, backend, key, f).await {
            Ok(result) => Ok(result),
            Err(ApiError::Conflict(_) | ApiError::NotFound) => Ok(json!({"status":"conflict"})),
            Err(ApiError::Forbidden(_) | ApiError::BadRequest(_)) => Ok(json!({"status":"denied"})),
            Err(ApiError::TooManyRequests(_)) => Ok(json!({"status":"retry"})),
            Err(err) => Err(err),
        };
    }
    let page = history(s, backend, &r, request.known, request.have).await?;
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hybrid_rooms r JOIN media_peers p ON p.backend=r.backend
       WHERE stream=? AND p.public_key=? AND p.revoked IS NULL AND (SELECT revision FROM e2ee_policy)=?)")
       .bind(&r.stream).bind(key).bind(r.revision).fetch_one(&s.db).await?;
    if !valid {
        return Err(ApiError::Conflict("policy changed"));
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{router, tests::call};
    use tiscord_crypto::{ed25519_sign, generate_identity_keypair};

    #[tokio::test]
    async fn signed_create_replay_conflict_and_revocation() {
        let s = crate::tests::legacy_guild_state().await;
        let app = router(s.clone());
        let (_, user) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username":"region","password":"testing123"}),
        )
        .await;
        let token = user["token"].as_str().unwrap();
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(token),
            json!({"name":"Local"}),
        )
        .await;
        let channels: Vec<(String, String)> =
            sqlx::query_as("SELECT id,kind FROM channels WHERE guild_id=?")
                .bind(g["id"].as_str().unwrap())
                .fetch_all(&s.db)
                .await
                .unwrap();
        let channel = &channels.iter().find(|c| c.1 == "text").unwrap().0;
        let voice = &channels.iter().find(|c| c.1 == "voice").unwrap().0;
        sqlx::query("INSERT INTO media_peers VALUES('east','node','wss://local','key',1,0,NULL)")
            .execute(&s.db)
            .await
            .unwrap();
        let keys = generate_identity_keypair().unwrap();
        let mut db = s.db.acquire().await.unwrap();
        let device = grant(
            &mut db,
            "east",
            channel,
            voice,
            user["user"]["id"].as_str().unwrap(),
            &keys.public_b64,
        )
        .await
        .unwrap();
        drop(db);
        let page = handle(
            &s,
            "east",
            "key",
            Request {
                known: None,
                have: None,
                event: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page["grants"][0]["device"], device["device"]);
        let mid = new_id();
        let signed = |id: &str, target: Option<&str>| {
            let payload=b64u_encode(json!({"id":id,"kind":if target.is_some(){"edit"}else{"create"},
                "target":target,"base":0,"device":device["device"],"stream":page["stream"],"content":"local"}).to_string().as_bytes());
            let signature = ed25519_sign(
                &keys.secret_b64,
                format!("tiscord-hybrid-op-v1\n{payload}").as_bytes(),
            )
            .unwrap();
            Request {
                known: None,
                have: None,
                event: Some(Forward {
                    payload,
                    signature,
                    offset: None,
                    data: None,
                }),
            }
        };
        for _ in 0..2 {
            assert_eq!(
                handle(&s, "east", "key", signed(&mid, None)).await.unwrap()["status"],
                "delivered"
            );
        }
        // A colliding create targeting a primary message ID (not in hybrid_receipts) must return
        // "conflict" cleanly rather than HTTP 500 (head-of-line poison pill regression check).
        let primary_msg_id = new_id();
        sqlx::query(
            "INSERT INTO messages(id,channel_id,author_id,content,created_at) VALUES(?,?,?,?,?)",
        )
        .bind(&primary_msg_id)
        .bind(channel)
        .bind(user["user"]["id"].as_str().unwrap())
        .bind("primary")
        .bind(now())
        .execute(&s.db)
        .await
        .unwrap();
        assert_eq!(
            handle(&s, "east", "key", signed(&primary_msg_id, None))
                .await
                .unwrap()["status"],
            "conflict"
        );
        sqlx::query("UPDATE messages SET content='other' WHERE id=?")
            .bind(&mid)
            .execute(&s.db)
            .await
            .unwrap();
        assert_eq!(
            handle(&s, "east", "key", signed(&new_id(), Some(&mid)))
                .await
                .unwrap()["status"],
            "conflict"
        );
        let current = handle(
            &s,
            "east",
            "key",
            Request {
                known: None,
                have: None,
                event: None,
            },
        )
        .await
        .unwrap();
        let hash = current["messages"][0]["hash"].as_str().unwrap();
        let delta = handle(
            &s,
            "east",
            "key",
            Request {
                known: None,
                have: Some(vec![hash.into()]),
                event: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(delta["messages"][0], hash);
        sqlx::query("DELETE FROM hybrid_devices")
            .execute(&s.db)
            .await
            .unwrap();
        assert_eq!(
            handle(&s, "east", "key", signed(&new_id(), None))
                .await
                .unwrap()["status"],
            "denied"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hybrid_receipts")
                .fetch_one(&s.db)
                .await
                .unwrap(),
            1
        );
    }
}
