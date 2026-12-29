//! WebSocket bridge for standalone external Music Bot services (`tiscord-music-bot`).
//!
//! External bots connect outbound to `GET /api/bots/music-bridge` using strictly
//! `Authorization: Bot tbot_...` (no human JWTs accepted). When a guild user requests
//! music search, playback, queue updates, or audio streaming, Tiscord enforces RBAC
//! authoritatively and forwards the RPC or reverse-pull stream request over the bridge.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    body::Body,
    extract::{
        Path as AxumPath, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

use crate::{
    AppState, auth,
    error::{ApiError, ApiResult},
    new_id, now,
};

const STREAM_TOKEN_TTL_SECS: i64 = 6 * 3600;
const RPC_DEFAULT_TIMEOUT: Duration = Duration::from_secs(25);
const RPC_LONG_TIMEOUT: Duration = Duration::from_secs(120);
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(120);

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn sign_stream_token(secret: &str, guild_id: &str, track_id: &str, exp: i64) -> String {
    let mut h = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC key");
    h.update(b":music-stream:");
    h.update(guild_id.as_bytes());
    h.update(b":");
    h.update(track_id.as_bytes());
    h.update(b":");
    h.update(exp.to_string().as_bytes());
    let sig: String = h
        .finalize()
        .into_bytes()
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{exp}.{sig}")
}

pub fn verify_stream_token(secret: &str, guild_id: &str, track_id: &str, tok: &str) -> bool {
    let Some((exp_s, _sig)) = tok.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_s.parse::<i64>() else {
        return false;
    };
    if exp < now() {
        return false;
    }
    let expected = sign_stream_token(secret, guild_id, track_id, exp);
    expected.len() == tok.len()
        && expected
            .bytes()
            .zip(tok.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn signed_stream_url(secret: &str, guild_id: &str, track_id: &str) -> String {
    let exp = now() + STREAM_TOKEN_TTL_SECS;
    let tok = sign_stream_token(secret, guild_id, track_id, exp);
    format!("/api/guilds/{guild_id}/music/stream/{track_id}?st={tok}")
}

/// Rewrites `stream_url` on `playback.current_track` and `queue[]` to freshly signed
/// Tiscord stream proxy URLs, and injects authoritative Tiscord voice listener counts.
pub fn decorate_state_payload(secret: &str, guild_id: &str, payload: &mut Value, listeners: usize) {
    let decorate_one = |obj: &mut Value| {
        obj["stream_url"] = Value::Null;
        if let Some(tid) = obj["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
            .map(String::from)
        {
            obj["stream_url"] = Value::String(signed_stream_url(secret, guild_id, &tid));
        }
    };
    if !payload.is_object() {
        return;
    }
    let ratio = payload["settings"]["vote_skip_ratio"]
        .as_f64()
        .unwrap_or(50.0);
    if let Some(pb) = payload.get_mut("playback").filter(|p| p.is_object()) {
        if pb.get("current_track").is_some_and(Value::is_object) {
            decorate_one(&mut pb["current_track"]);
        }
        let needed = ((listeners.max(1) as f64) * (ratio / 100.0))
            .ceil()
            .max(1.0) as usize;
        pb["listeners"] = json!(listeners);
        pb["vote_skip_needed"] = json!(needed);
    }
    if let Some(queue) = payload.get_mut("queue").and_then(Value::as_array_mut) {
        for item in queue {
            if item.is_object() {
                decorate_one(item);
            }
        }
    }
    payload["guild_id"] = Value::String(guild_id.to_string());
    payload["server_time_ms"] = json!(now_ms());
}

#[derive(Clone, Debug, Serialize)]
pub struct ConnectedBotInfo {
    pub bot_id: String,
    pub username: String,
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub capabilities: Vec<String>,
    pub engine: Value,
    pub connected_at: i64,
    pub guild_count: usize,
}

#[derive(Clone)]
struct ConnectedBot {
    info: ConnectedBotInfo,
    token_hash: String,
    tx: mpsc::Sender<Message>,
    conn_id: String,
}

pub struct BridgeStreamResponse {
    pub status: u16,
    pub content_type: String,
    pub content_range: Option<String>,
    pub total_length: Option<u64>,
    pub error: Option<String>,
    pub body: Body,
}

type RpcWaiter = oneshot::Sender<Result<Value, (u16, String)>>;
type StreamWaiter = oneshot::Sender<BridgeStreamResponse>;

#[derive(Clone, Default)]
pub struct MusicBridge {
    bots: Arc<RwLock<HashMap<String, ConnectedBot>>>,
    pending_rpc: Arc<Mutex<HashMap<(String, String), RpcWaiter>>>,
    pending_streams: Arc<Mutex<HashMap<(String, String), StreamWaiter>>>,
}

impl MusicBridge {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn disconnect(&self, id: &str) {
        if let Some(bot) = self.bots.write().await.remove(id) {
            let _ = bot.tx.try_send(Message::Close(None));
        }
    }

    // Notify a running bot immediately, including when its last link is removed.
    // Authorization is checked against SQLite on every RPC, stream and broadcast.
    pub async fn refresh_links(&self, db: &sqlx::SqlitePool, id: &str) {
        let Ok(guilds) = sqlx::query_scalar::<_, String>(
            "SELECT guild_id FROM guild_music_links WHERE bot_id=? ORDER BY guild_id",
        )
        .bind(id)
        .fetch_all(db)
        .await
        else {
            return;
        };
        if let Some(bot) = self.bots.write().await.get_mut(id) {
            bot.info.guild_count = guilds.len();
            let ready = json!({"type":"music_bridge.ready","bot_id":id,"bot_username":bot.info.username,"guilds":guilds});
            let _ = bot.tx.try_send(Message::Text(ready.to_string().into()));
        }
    }

    pub async fn connected_bots_summary(&self) -> Vec<ConnectedBotInfo> {
        let mut out: Vec<ConnectedBotInfo> = self
            .bots
            .read()
            .await
            .values()
            .map(|b| b.info.clone())
            .collect();
        out.sort_by(|a, b| a.username.cmp(&b.username));
        out
    }

    pub async fn bot_for_guild(
        &self,
        db: &sqlx::SqlitePool,
        guild_id: &str,
    ) -> ApiResult<Option<ConnectedBotInfo>> {
        Ok(self.resolve_bot(db, guild_id).await?.map(|b| b.info))
    }

    async fn resolve_bot(
        &self,
        db: &sqlx::SqlitePool,
        guild_id: &str,
    ) -> ApiResult<Option<ConnectedBot>> {
        let bot_ids: Vec<(String,String)> = sqlx::query_as(
            "SELECT u.id,u.bot_token_hash FROM guilds g
             JOIN guild_music_links l ON l.guild_id=g.id
             JOIN users u ON u.id=l.bot_id
             LEFT JOIN guild_bot_apps a ON a.guild_id=g.id AND a.app_id='music-player'
             WHERE g.id = ? AND u.is_bot = 1 AND u.bot_token_hash IS NOT NULL AND COALESCE(a.enabled,1)=1
             ORDER BY u.username ASC",
        )
        .bind(guild_id)
        .fetch_all(db)
        .await?;
        let bots = self.bots.read().await;
        for (bid, hash) in bot_ids {
            if let Some(conn) = bots
                .get(&bid)
                .filter(|b| b.token_hash == hash && !b.tx.is_closed())
            {
                return Ok(Some(conn.clone()));
            }
        }
        Ok(None)
    }

    pub async fn call_rpc(
        &self,
        db: &sqlx::SqlitePool,
        guild_id: &str,
        op: &str,
        actor: Value,
        payload: Value,
    ) -> ApiResult<Value> {
        let timeout = match op {
            "enqueue" | "artist_radio" | "create_playlist" | "search" => RPC_LONG_TIMEOUT,
            _ => RPC_DEFAULT_TIMEOUT,
        };
        let bot = self.resolve_bot(db, guild_id).await?.ok_or(
            ApiError::ServiceUnavailable(
                "no music bot is connected to this server — choose Link music only in Bots & Apps first",
            ),
        )?;
        let req_id = new_id();
        let (tx, rx) = oneshot::channel();
        self.pending_rpc
            .lock()
            .await
            .insert((bot.conn_id.clone(), req_id.clone()), tx);

        let frame = json!({
            "type": "rpc.request",
            "id": req_id,
            "op": op,
            "guild_id": guild_id,
            "actor": actor,
            "payload": payload,
        });
        if bot
            .tx
            .try_send(Message::Text(frame.to_string().into()))
            .is_err()
        {
            self.pending_rpc.lock().await.remove(&(bot.conn_id, req_id));
            return Err(ApiError::ServiceUnavailable("music bot connection dropped"));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(body))) => Ok(body),
            Ok(Ok(Err((status, msg)))) => Err(map_bot_error(status, msg)),
            Ok(Err(_)) => Err(ApiError::ServiceUnavailable("music bot disconnected")),
            Err(_) => {
                self.pending_rpc.lock().await.remove(&(bot.conn_id, req_id));
                Err(ApiError::ServiceUnavailable("music bot request timed out"))
            }
        }
    }

    pub async fn open_stream(
        &self,
        db: &sqlx::SqlitePool,
        guild_id: &str,
        track_id: &str,
        range_header: Option<&str>,
    ) -> ApiResult<BridgeStreamResponse> {
        let bot = self
            .resolve_bot(db, guild_id)
            .await?
            .ok_or(ApiError::ServiceUnavailable(
                "no music bot is connected to this server",
            ))?;
        let stream_id = new_id();
        let (tx, rx) = oneshot::channel();
        self.pending_streams
            .lock()
            .await
            .insert((bot.conn_id.clone(), stream_id.clone()), tx);

        let frame = json!({
            "type": "stream.open",
            "stream_id": stream_id,
            "guild_id": guild_id,
            "track_id": track_id,
            "range": range_header,
        });
        if bot
            .tx
            .try_send(Message::Text(frame.to_string().into()))
            .is_err()
        {
            self.pending_streams
                .lock()
                .await
                .remove(&(bot.conn_id, stream_id));
            return Err(ApiError::ServiceUnavailable("music bot connection dropped"));
        }

        match tokio::time::timeout(STREAM_OPEN_TIMEOUT, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(ApiError::ServiceUnavailable("music bot disconnected")),
            Err(_) => {
                self.pending_streams
                    .lock()
                    .await
                    .remove(&(bot.conn_id, stream_id));
                Err(ApiError::ServiceUnavailable("audio stream timed out"))
            }
        }
    }
}

fn map_bot_error(status: u16, msg: String) -> ApiError {
    match status {
        400 => ApiError::BadRequestMsg(msg),
        401 => ApiError::Unauthorized,
        403 => ApiError::Forbidden("forbidden by music bot"),
        404 => ApiError::NotFound,
        409 => ApiError::Conflict("conflict"),
        429 => ApiError::TooManyRequests("rate limited"),
        503 => ApiError::ServiceUnavailable("music bot unavailable"),
        _ => ApiError::Internal(format!("music bot error ({status}): {msg}")),
    }
}

async fn authenticate_bot(
    db: &sqlx::SqlitePool,
    headers: &HeaderMap,
) -> ApiResult<(String, String, String)> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|v| {
            v.strip_prefix("Bot ")
                .or_else(|| v.strip_prefix("bot "))
                .map(str::trim)
        })
        .filter(|t| !t.is_empty())
        .ok_or(ApiError::Unauthorized)?;

    let bot_id = auth::verify_bot_token(db, raw)
        .await
        .ok_or(ApiError::Unauthorized)?;
    let username: String =
        sqlx::query_scalar("SELECT username FROM users WHERE id = ? AND is_bot = 1")
            .bind(&bot_id)
            .fetch_optional(db)
            .await?
            .ok_or(ApiError::Unauthorized)?;
    Ok((bot_id, username, auth::hash_bot_token(raw)))
}

/// `GET /api/bots/music-bridge` — WebSocket endpoint for external `tiscord-music-bot` services.
pub async fn ws_upgrade(
    State(s): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let (bot_id, username, token_hash) = match authenticate_bot(&s.db, &headers).await {
        Ok(pair) => pair,
        Err(e) => return e.into_response(),
    };
    ws.max_message_size(4 * 1024 * 1024)
        .on_upgrade(move |socket| handle_bot_socket(s, bot_id, username, token_hash, socket))
}

async fn handle_bot_socket(
    s: AppState,
    bot_id: String,
    username: String,
    token_hash: String,
    socket: WebSocket,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(128);
    let conn_id = new_id();

    let writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                Some(msg) = out_rx.recv() => {
                    if ws_tx.send(msg).await.is_err() {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut registered = false;
    while let Ok(Some(frame)) = tokio::time::timeout(Duration::from_secs(75), ws_rx.next()).await {
        let msg = match frame {
            Ok(m) => m,
            Err(_) => break,
        };
        match msg {
            Message::Text(txt) => {
                let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                match v["type"].as_str() {
                    Some("music_bridge.hello") => {
                        if registered || v["app_id"] != "music-player" {
                            break;
                        }
                        registered = true;
                        let valid = sqlx::query_scalar::<_, i64>(
                            "SELECT COUNT(*) FROM users WHERE id=? AND bot_token_hash=?",
                        )
                        .bind(&bot_id)
                        .bind(&token_hash)
                        .fetch_one(&s.db)
                        .await
                        .unwrap_or(0);
                        if valid != 1 {
                            break;
                        }
                        let guilds: Vec<String> = sqlx::query_scalar(
                            "SELECT guild_id FROM guild_music_links WHERE bot_id = ? ORDER BY guild_id ASC",
                        )
                        .bind(&bot_id)
                        .fetch_all(&s.db)
                        .await
                        .unwrap_or_default();
                        let capabilities = v["capabilities"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let info = ConnectedBotInfo {
                            bot_id: bot_id.clone(),
                            username: username.clone(),
                            app_id: v["app_id"].as_str().unwrap_or("music-player").to_string(),
                            name: v["name"].as_str().unwrap_or("Music Player").to_string(),
                            version: v["version"].as_str().unwrap_or("0.1.0").to_string(),
                            capabilities,
                            engine: v["engine"].clone(),
                            connected_at: now(),
                            guild_count: guilds.len(),
                        };
                        s.music_bridge.bots.write().await.insert(
                            bot_id.clone(),
                            ConnectedBot {
                                info,
                                token_hash: token_hash.clone(),
                                tx: out_tx.clone(),
                                conn_id: conn_id.clone(),
                            },
                        );
                        tracing::info!(
                            bot_id = %bot_id,
                            bot_username = %username,
                            guilds = guilds.len(),
                            "external music bot connected"
                        );
                        let ready = json!({
                            "type": "music_bridge.ready",
                            "bot_id": bot_id,
                            "bot_username": username,
                            "guilds": guilds,
                        });
                        let _ = out_tx.try_send(Message::Text(ready.to_string().into()));
                    }
                    Some("rpc.response") => {
                        let req_id = v["id"].as_str().unwrap_or("");
                        if let Some(waiter) = s
                            .music_bridge
                            .pending_rpc
                            .lock()
                            .await
                            .remove(&(conn_id.clone(), req_id.to_owned()))
                        {
                            if v["ok"].as_bool().unwrap_or(false) {
                                let _ = waiter.send(Ok(v["body"].clone()));
                            } else {
                                let status = v["status"].as_u64().unwrap_or(500) as u16;
                                let err =
                                    v["error"].as_str().unwrap_or("music bot error").to_string();
                                let _ = waiter.send(Err((status, err)));
                            }
                        }
                    }
                    Some("music.state") => {
                        let Some(guild_id) = v["guild_id"].as_str() else {
                            continue;
                        };
                        let Ok(Some(active)) = s.music_bridge.resolve_bot(&s.db, guild_id).await
                        else {
                            continue;
                        };
                        if active.conn_id != conn_id
                            || !v["state"]["settings"].is_object()
                            || !v["state"]["playback"].is_object()
                            || !v["state"]["engine"].is_object()
                        {
                            continue;
                        }
                        let mut state = v["state"].clone();
                        state["my_role"] = Value::Null;
                        let ch_id = v["channel_id"]
                            .as_str()
                            .or_else(|| state["channel_id"].as_str())
                            .or_else(|| state["settings"]["channel_id"].as_str())
                            .map(str::trim)
                            .filter(|c| !c.is_empty())
                            .map(String::from);
                        if let Some(ref cid) = ch_id {
                            // Scope room playback broadcasts strictly to participants in that voice channel.
                            let in_chan = s.hub.voice_in_channel(cid).await;
                            decorate_state_payload(
                                &s.config.jwt_secret,
                                guild_id,
                                &mut state,
                                in_chan.len(),
                            );
                            let mut seen = std::collections::HashSet::new();
                            for vs in in_chan {
                                if seen.insert(vs.user_id.clone()) {
                                    s.hub.send(&vs.user_id, "music.state", &state).await;
                                }
                            }
                        } else {
                            // Guild-wide settings/playlist refresh for guild members not currently in voice.
                            decorate_state_payload(&s.config.jwt_secret, guild_id, &mut state, 0);
                            let in_voice: std::collections::HashSet<String> = s
                                .hub
                                .voice_in_guild(guild_id)
                                .await
                                .into_iter()
                                .map(|vs| vs.user_id)
                                .collect();
                            let members: Vec<(String,)> = sqlx::query_as(
                                "SELECT user_id FROM guild_members WHERE guild_id = ?",
                            )
                            .bind(guild_id)
                            .fetch_all(&s.db)
                            .await
                            .unwrap_or_default();
                            for (uid,) in members {
                                if !in_voice.contains(&uid) {
                                    s.hub.send(&uid, "music.state", &state).await;
                                }
                            }
                        }
                    }
                    Some("ping") => {
                        let _ = out_tx
                            .try_send(Message::Text(json!({"type": "pong"}).to_string().into()));
                    }
                    _ => {}
                }
            }
            Message::Ping(p) => {
                let _ = out_tx.try_send(Message::Pong(p));
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    s.music_bridge
        .pending_rpc
        .lock()
        .await
        .retain(|(id, _), _| id != &conn_id);
    s.music_bridge
        .pending_streams
        .lock()
        .await
        .retain(|(id, _), _| id != &conn_id);
    let mut bots = s.music_bridge.bots.write().await;
    if bots.get(&bot_id).is_some_and(|cur| cur.conn_id == conn_id) {
        bots.remove(&bot_id);
        tracing::info!(bot_id = %bot_id, bot_username = %username, "external music bot disconnected");
    }
}

/// `POST /api/bots/music-bridge/streams/{stream_id}` — bot pushes raw audio stream
/// bytes back to Tiscord, which pipes them directly into the waiting client HTTP response.
pub async fn upload_stream(
    State(s): State<AppState>,
    AxumPath(stream_id): AxumPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (bot_id, _, _) = match authenticate_bot(&s.db, &headers).await {
        Ok(pair) => pair,
        Err(e) => return e.into_response(),
    };
    let Some(conn) = s.music_bridge.bots.read().await.get(&bot_id).cloned() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(waiter) = s
        .music_bridge
        .pending_streams
        .lock()
        .await
        .remove(&(conn.conn_id, stream_id))
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "stream request expired or unknown" })),
        )
            .into_response();
    };
    let status = headers
        .get("X-Stream-Status")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(200);
    let content_type = headers
        .get("X-Stream-Content-Type")
        .or_else(|| headers.get(header::CONTENT_TYPE))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let content_type = match content_type.as_str() {
        "audio/webm" | "audio/mp4" | "audio/mpeg" | "audio/ogg" => content_type,
        _ => "application/octet-stream".to_owned(),
    };
    let content_range = headers
        .get("X-Stream-Content-Range")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let total_length = headers
        .get("X-Stream-Total-Length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let error = headers
        .get("X-Stream-Error")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(8);
    let piped_stream = futures_util::stream::unfold(chunk_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let _ = waiter.send(BridgeStreamResponse {
        status,
        content_type,
        content_range,
        total_length,
        error,
        body: Body::from_stream(piped_stream),
    });
    let mut inbound = body.into_data_stream();
    while let Some(chunk) = inbound.next().await {
        let mapped = chunk.map_err(|e| std::io::Error::other(e.to_string()));
        if chunk_tx.send(mapped).await.is_err() {
            break;
        }
    }
    drop(chunk_tx);
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_urls_are_scoped_and_expire() {
        let token = sign_stream_token("secret", "g", "t", now() + 60);
        assert!(verify_stream_token("secret", "g", "t", &token));
        assert!(!verify_stream_token("secret", "other", "t", &token));
        assert!(!verify_stream_token("secret", "g", "other", &token));
        assert!(!verify_stream_token(
            "secret",
            "g",
            "t",
            &sign_stream_token("secret", "g", "t", now() - 1)
        ));
    }
}
