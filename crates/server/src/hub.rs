//! In-memory fan-out of realtime events to connected WebSocket clients (Elixir-Gateway style):
//! - Bounded `mpsc::channel(512)` per socket (zero unbounded RAM growth)
//! - Priority backpressure: droppable ephemeral events (`typing`, `activity.update`, `presence.update`)
//!   are shed when a slow client's queue fills; stalled sockets failing critical events are evicted
//! - Dual wire serialization (`Json` text frames and `MsgPack` binary frames via `rmp-serde`)

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::Serialize;
use tokio::sync::{
    RwLock,
    mpsc::{self, error::TrySendError},
};

pub const SOCKET_QUEUE_CAPACITY: usize = 512;
pub const REPLAY_BUFFER_CAPACITY: usize = 256;
pub const REPLAY_TTL_SECS: i64 = 300;

#[derive(Clone, Debug)]
pub struct BufferedEvent {
    pub seq: u64,
    pub guild_id: Option<String>,
    pub channel_id: Option<String>,
    pub group_id: Option<String>,
    pub thread_id: Option<String>,
    pub json: String,
}

struct UserReplay {
    session_id: String,
    next_seq: u64,
    events: VecDeque<BufferedEvent>,
    updated_at: i64,
}

static SINK_IDS: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFormat {
    Json,
    MsgPack,
}

#[derive(Clone, Debug, Serialize)]
pub struct VoiceState {
    pub user_id: String,
    pub username: String,
    pub guild_id: String,
    pub channel_id: String,
    pub camera_on: bool,
    pub sharing: bool,
    pub self_muted: bool,
    pub self_deafened: bool,
    pub server_muted: bool,
    pub server_deafened: bool,
    pub priority: bool,
    #[serde(skip)]
    pub socket: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct GameActivity {
    pub game_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub started_at: i64,
    #[serde(skip)]
    pub socket: u64,
}

enum SocketChan {
    Json(mpsc::Sender<String>),
    MsgPack(mpsc::Sender<Vec<u8>>),
}

impl SocketChan {
    fn is_closed(&self) -> bool {
        match self {
            Self::Json(tx) => tx.is_closed(),
            Self::MsgPack(tx) => tx.is_closed(),
        }
    }
}

struct SocketSink {
    id: u64,
    session_id: Option<String>,
    chan: SocketChan,
}

#[derive(Clone, Debug, Serialize)]
pub struct StreamThumbnail {
    pub data_url: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct VoiceChannelStatus {
    pub channel_id: String,
    pub status: Option<String>,
    pub updated_by: Option<String>,
    pub updated_at: Option<i64>,
    pub thumbnails: HashMap<String, StreamThumbnail>,
}

type WhisperMap = HashMap<String, (String, Vec<String>)>;

#[derive(Clone, Default)]
pub struct Hub {
    inner: Arc<RwLock<HashMap<String, Vec<SocketSink>>>>,
    voice: Arc<RwLock<HashMap<String, VoiceState>>>,
    /// Per-voice-channel status text and pre-Watch stream preview thumbnails (V07).
    voice_channel_status: Arc<RwLock<HashMap<String, VoiceChannelStatus>>>,
    activity: Arc<RwLock<HashMap<String, GameActivity>>>,
    /// User's chosen presence preference ('online' | 'idle' | 'dnd' | 'invisible').
    presence_pref: Arc<RwLock<HashMap<String, String>>>,
    /// Active whisper targets per sender `(sender_id -> (guild_id, Vec<target_user_id>))`.
    whispers: Arc<RwLock<WhisperMap>>,
    /// Rate-limit map for pokes `(from_id, to_id) -> last_unix_sec`.
    poke_last: Arc<RwLock<HashMap<(String, String), i64>>>,
    /// Rate-limit map for soundboard `user_id -> last_unix_sec`.
    sound_last: Arc<RwLock<HashMap<String, i64>>>,
    /// Verified voice-token grants `(user_id, channel_id) -> expires_unix_sec` for passworded channels.
    voice_passes: Arc<RwLock<HashMap<(String, String), i64>>>,
    /// Per-user bounded replay buffer for WebSocket resume (`session_id` + `seq`).
    replay: Arc<RwLock<HashMap<String, UserReplay>>>,
}

#[derive(Serialize)]
pub struct Event<'a, T: Serialize> {
    pub t: &'a str,
    pub d: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
}

#[inline]
fn is_droppable_event(kind: &str) -> bool {
    matches!(kind, "typing" | "activity.update" | "presence.update")
}

impl Hub {
    pub async fn register(&self, user_id: &str) -> mpsc::Receiver<String> {
        self.register_with_status(user_id).await.0
    }

    pub async fn register_with_capacity(
        &self,
        user_id: &str,
        cap: usize,
    ) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel(cap.max(1));
        let sink = SocketSink {
            id: SINK_IDS.fetch_add(1, Ordering::Relaxed),
            session_id: None,
            chan: SocketChan::Json(tx),
        };
        let mut map = self.inner.write().await;
        let entry = map.entry(user_id.to_string()).or_default();
        entry.retain(|s| !s.chan.is_closed());
        entry.push(sink);
        rx
    }

    /// Registers a JSON WebSocket and returns `(rx, went_online)` where `went_online` is true
    /// when the user transitioned from offline (0 live sockets) to online.
    pub async fn register_with_status(&self, user_id: &str) -> (mpsc::Receiver<String>, bool) {
        self.register_with_session(user_id, None).await
    }

    pub async fn register_with_session(
        &self,
        user_id: &str,
        session_id: Option<String>,
    ) -> (mpsc::Receiver<String>, bool) {
        let (tx, rx) = mpsc::channel(SOCKET_QUEUE_CAPACITY);
        let sink = SocketSink {
            id: SINK_IDS.fetch_add(1, Ordering::Relaxed),
            session_id,
            chan: SocketChan::Json(tx),
        };
        let mut map = self.inner.write().await;
        let entry = map.entry(user_id.to_string()).or_default();
        entry.retain(|s| !s.chan.is_closed());
        let went_online = entry.is_empty();
        entry.push(sink);
        (rx, went_online)
    }

    /// Registers a binary MessagePack WebSocket and returns `(rx, went_online)`.
    #[allow(dead_code)]
    pub async fn register_msgpack_with_status(
        &self,
        user_id: &str,
    ) -> (mpsc::Receiver<Vec<u8>>, bool) {
        self.register_msgpack_with_session(user_id, None).await
    }

    pub async fn register_msgpack_with_session(
        &self,
        user_id: &str,
        session_id: Option<String>,
    ) -> (mpsc::Receiver<Vec<u8>>, bool) {
        let (tx, rx) = mpsc::channel(SOCKET_QUEUE_CAPACITY);
        let sink = SocketSink {
            id: SINK_IDS.fetch_add(1, Ordering::Relaxed),
            session_id,
            chan: SocketChan::MsgPack(tx),
        };
        let mut map = self.inner.write().await;
        let entry = map.entry(user_id.to_string()).or_default();
        entry.retain(|s| !s.chan.is_closed());
        let went_online = entry.is_empty();
        entry.push(sink);
        (rx, went_online)
    }

    /// Closes all active WebSockets bound to a specific revoked session ID.
    pub async fn close_session(&self, user_id: &str, session_id: &str) -> usize {
        let mut map = self.inner.write().await;
        let Some(v) = map.get_mut(user_id) else {
            return 0;
        };
        let before = v.len();
        v.retain(|s| s.session_id.as_deref() != Some(session_id));
        let closed = before - v.len();
        if v.is_empty() {
            map.remove(user_id);
        }
        closed
    }

    pub async fn disconnect_user(&self, user_id: &str) {
        self.inner.write().await.remove(user_id);
    }

    /// Prunes closed sockets and returns true if the user is now offline.
    pub async fn prune(&self, user_id: &str) -> bool {
        let mut map = self.inner.write().await;
        if let Some(v) = map.get_mut(user_id) {
            v.retain(|s| !s.chan.is_closed());
            if v.is_empty() {
                map.remove(user_id);
                return true;
            }
            return false;
        }
        true
    }

    pub async fn set_presence_pref(&self, user_id: &str, status: &str) {
        self.presence_pref
            .write()
            .await
            .insert(user_id.to_string(), status.to_string());
    }

    pub async fn get_presence_pref(&self, user_id: &str) -> String {
        self.presence_pref
            .read()
            .await
            .get(user_id)
            .cloned()
            .unwrap_or_else(|| "online".to_string())
    }

    /// Whether the user has an active WebSocket connection (ignores invisible mode).
    pub async fn is_connected(&self, user_id: &str) -> bool {
        self.inner
            .read()
            .await
            .get(user_id)
            .is_some_and(|v| v.iter().any(|s| !s.chan.is_closed()))
    }

    /// Public presence status as visible to other users (`online` | `idle` | `dnd` | `offline`).
    pub async fn public_presence(&self, user_id: &str, db_pref: Option<&str>) -> String {
        if !self.is_connected(user_id).await {
            return "offline".to_string();
        }
        let pref = match db_pref {
            Some(p) => p.to_string(),
            None => self.get_presence_pref(user_id).await,
        };
        if pref == "invisible" {
            "offline".to_string()
        } else {
            pref
        }
    }

    /// Whether the user appears online to peers (false when disconnected OR invisible).
    pub async fn is_online(&self, user_id: &str) -> bool {
        self.public_presence(user_id, None).await != "offline"
    }

    /// Record that `state.user_id` is in a voice channel (replacing any previous one).
    pub async fn voice_join(&self, state: VoiceState) {
        self.voice
            .write()
            .await
            .insert(state.user_id.clone(), state);
    }

    /// Remove the user's voice state. With `socket`, only if it was set by that socket
    /// (so closing an old tab does not drop a newer connection's state).
    pub async fn voice_leave(&self, user_id: &str, socket: Option<u64>) -> Option<VoiceState> {
        let removed = {
            let mut map = self.voice.write().await;
            match map.get(user_id) {
                Some(v) if socket.is_none_or(|s| s == v.socket) => map.remove(user_id),
                _ => None,
            }
        };
        if let Some(ref vs) = removed {
            self.clear_stream_thumbnail(&vs.channel_id, user_id).await;
        }
        removed
    }

    /// Authoritatively remove `user_id` from `channel_id` (ignoring stale events if they already switched channels).
    pub async fn voice_leave_channel(&self, user_id: &str, channel_id: &str) -> Option<VoiceState> {
        let removed = {
            let mut map = self.voice.write().await;
            match map.get(user_id) {
                Some(v) if v.channel_id == channel_id => map.remove(user_id),
                _ => None,
            }
        };
        if removed.is_some() {
            self.clear_stream_thumbnail(channel_id, user_id).await;
        }
        removed
    }

    /// Remove all participants currently tracked in `channel_id` (e.g. on LiveKit `room_finished`).
    pub async fn voice_leave_all_in_channel(&self, channel_id: &str) -> Vec<VoiceState> {
        let removed = {
            let mut map = self.voice.write().await;
            let uids: Vec<String> = map
                .iter()
                .filter(|(_, v)| v.channel_id == channel_id)
                .map(|(uid, _)| uid.clone())
                .collect();
            let mut out = Vec::with_capacity(uids.len());
            for uid in uids {
                if let Some(st) = map.remove(&uid) {
                    out.push(st);
                }
            }
            out
        };
        self.clear_all_stream_thumbnails(channel_id).await;
        removed
    }

    pub async fn voice_in_guild(&self, guild_id: &str) -> Vec<VoiceState> {
        self.voice
            .read()
            .await
            .values()
            .filter(|v| v.guild_id == guild_id)
            .cloned()
            .collect()
    }

    pub async fn voice_in_channel(&self, channel_id: &str) -> Vec<VoiceState> {
        self.voice
            .read()
            .await
            .values()
            .filter(|v| v.channel_id == channel_id)
            .cloned()
            .collect()
    }

    pub async fn voice_get(&self, user_id: &str) -> Option<VoiceState> {
        self.voice.read().await.get(user_id).cloned()
    }

    pub async fn voice_update<F: FnOnce(&mut VoiceState)>(
        &self,
        user_id: &str,
        f: F,
    ) -> Option<VoiceState> {
        let mut map = self.voice.write().await;
        let st = map.get_mut(user_id)?;
        f(st);
        Some(st.clone())
    }

    pub async fn set_whisper(
        &self,
        sender_id: &str,
        guild_id: String,
        targets: Vec<String>,
    ) -> Option<(String, Vec<String>)> {
        self.whispers
            .write()
            .await
            .insert(sender_id.to_string(), (guild_id, targets))
    }

    pub async fn clear_whisper(&self, sender_id: &str) -> Option<(String, Vec<String>)> {
        self.whispers.write().await.remove(sender_id)
    }

    pub async fn check_poke_cooldown(
        &self,
        from_id: &str,
        to_id: &str,
        now_sec: i64,
        cooldown_secs: i64,
    ) -> bool {
        let mut map = self.poke_last.write().await;
        let key = (from_id.to_string(), to_id.to_string());
        if let Some(&last) = map.get(&key)
            && now_sec - last < cooldown_secs
        {
            return false;
        }
        map.insert(key, now_sec);
        true
    }

    pub async fn check_sound_cooldown(
        &self,
        user_id: &str,
        now_sec: i64,
        cooldown_secs: i64,
    ) -> bool {
        let mut map = self.sound_last.write().await;
        if let Some(&last) = map.get(user_id)
            && now_sec - last < cooldown_secs
        {
            return false;
        }
        map.insert(user_id.to_string(), now_sec);
        true
    }

    pub async fn set_activity(&self, user_id: &str, act: GameActivity) -> GameActivity {
        let mut map = self.activity.write().await;
        // Preserve original started_at when the same game stays active across reconnects/updates.
        let merged = match map.get(user_id) {
            Some(existing) if existing.game_id == act.game_id => GameActivity {
                started_at: existing.started_at,
                ..act
            },
            _ => act,
        };
        map.insert(user_id.to_string(), merged.clone());
        merged
    }

    pub async fn clear_activity(&self, user_id: &str, socket: Option<u64>) -> bool {
        let mut map = self.activity.write().await;
        match map.get(user_id) {
            Some(a) if socket.is_none_or(|s| s == a.socket) => map.remove(user_id).is_some(),
            _ => false,
        }
    }

    pub async fn get_activity(&self, user_id: &str) -> Option<GameActivity> {
        self.activity.read().await.get(user_id).cloned()
    }

    pub async fn send<T: Serialize>(&self, user_id: &str, kind: &str, data: T) {
        let droppable = is_droppable_event(kind);
        let mut evict_ids: Vec<u64> = Vec::new();
        let mut has_closed = false;

        let (need_json, need_msgpack, has_sinks) = {
            let guard = self.inner.read().await;
            match guard.get(user_id) {
                Some(sinks) => {
                    let mut nj = false;
                    let mut nm = false;
                    for s in sinks {
                        match &s.chan {
                            SocketChan::Json(tx) if !tx.is_closed() => nj = true,
                            SocketChan::MsgPack(tx) if !tx.is_closed() => nm = true,
                            _ => has_closed = true,
                        }
                    }
                    (nj, nm, true)
                }
                None => (false, false, false),
            }
        };

        if !need_json && !need_msgpack {
            if !droppable && (has_sinks || self.replay.read().await.contains_key(user_id)) {
                let _ = self.record_replay_event(user_id, kind, &data).await;
            }
            if has_closed {
                let _ = self.prune(user_id).await;
            }
            return;
        }

        let (seq_opt, pre_json) = if !droppable {
            match self.record_replay_event(user_id, kind, &data).await {
                Some((s, j)) => (Some(s), Some(j)),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        let evt = Event {
            t: kind,
            d: &data,
            seq: seq_opt,
        };
        let json_payload = if need_json {
            pre_json.or_else(|| serde_json::to_string(&evt).ok())
        } else {
            None
        };
        let msgpack_payload = if need_msgpack {
            rmp_serde::to_vec_named(&evt).ok()
        } else {
            None
        };

        {
            let guard = self.inner.read().await;
            if let Some(sinks) = guard.get(user_id) {
                for sink in sinks {
                    match &sink.chan {
                        SocketChan::Json(tx) => {
                            let Some(ref text) = json_payload else {
                                continue;
                            };
                            match tx.try_send(text.clone()) {
                                Ok(()) => {}
                                Err(TrySendError::Closed(_)) => has_closed = true,
                                Err(TrySendError::Full(_)) => {
                                    if !droppable {
                                        evict_ids.push(sink.id);
                                    }
                                }
                            }
                        }
                        SocketChan::MsgPack(tx) => {
                            let Some(ref bin) = msgpack_payload else {
                                continue;
                            };
                            match tx.try_send(bin.clone()) {
                                Ok(()) => {}
                                Err(TrySendError::Closed(_)) => has_closed = true,
                                Err(TrySendError::Full(_)) => {
                                    if !droppable {
                                        evict_ids.push(sink.id);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if has_closed || !evict_ids.is_empty() {
            let mut map = self.inner.write().await;
            if let Some(v) = map.get_mut(user_id) {
                v.retain(|s| !s.chan.is_closed() && !evict_ids.contains(&s.id));
                if v.is_empty() {
                    map.remove(user_id);
                }
            }
        }
    }

    pub async fn record_voice_pass(&self, user_id: &str, channel_id: &str, expires_at: i64) {
        let mut map = self.voice_passes.write().await;
        if map.len() > 1024 {
            let now_ts = crate::now();
            map.retain(|_, exp| *exp > now_ts);
        }
        map.insert((user_id.to_string(), channel_id.to_string()), expires_at);
    }

    pub async fn has_voice_pass(&self, user_id: &str, channel_id: &str, now_ts: i64) -> bool {
        let map = self.voice_passes.read().await;
        map.get(&(user_id.to_string(), channel_id.to_string()))
            .is_some_and(|exp| *exp > now_ts)
    }

    /// Allocates a monotonic `seq`, stamps it into the serialized event, and appends to the
    /// user's bounded replay buffer for WS resume (with periodic expired-entry pruning).
    async fn record_replay_event<T: Serialize>(
        &self,
        user_id: &str,
        kind: &str,
        data: &T,
    ) -> Option<(u64, String)> {
        let now_ts = crate::now();
        let data_val = serde_json::to_value(data).ok()?;
        let guild_id = data_val
            .get("guild_id")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let channel_id = data_val
            .get("channel_id")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let group_id = data_val
            .get("group_id")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let thread_id = data_val
            .get("thread_id")
            .and_then(|x| x.as_str())
            .or_else(|| {
                data_val
                    .get("message")
                    .and_then(|m| m.get("thread_id"))
                    .and_then(|x| x.as_str())
            })
            .map(str::to_string);

        let mut map = self.replay.write().await;
        if map.len() > 256 {
            map.retain(|_, entry| now_ts - entry.updated_at <= REPLAY_TTL_SECS);
        }
        let entry = map
            .entry(user_id.to_string())
            .or_insert_with(|| UserReplay {
                session_id: crate::new_id(),
                next_seq: 1,
                events: VecDeque::with_capacity(REPLAY_BUFFER_CAPACITY),
                updated_at: now_ts,
            });
        let seq = entry.next_seq;
        entry.next_seq += 1;
        entry.updated_at = now_ts;
        let payload = serde_json::to_string(&Event {
            t: kind,
            d: &data_val,
            seq: Some(seq),
        })
        .ok()?;
        if entry.events.len() >= REPLAY_BUFFER_CAPACITY {
            entry.events.pop_front();
        }
        entry.events.push_back(BufferedEvent {
            seq,
            guild_id,
            channel_id,
            group_id,
            thread_id,
            json: payload.clone(),
        });
        Some((seq, payload))
    }

    /// Returns `(session_id, latest_seq)` for a fresh `ready` payload, creating a session if needed.
    pub async fn session_info(&self, user_id: &str) -> (String, u64) {
        let now_ts = crate::now();
        let mut map = self.replay.write().await;
        let entry = map
            .entry(user_id.to_string())
            .or_insert_with(|| UserReplay {
                session_id: crate::new_id(),
                next_seq: 1,
                events: VecDeque::with_capacity(REPLAY_BUFFER_CAPACITY),
                updated_at: now_ts,
            });
        if now_ts - entry.updated_at > REPLAY_TTL_SECS {
            entry.session_id = crate::new_id();
            entry.events.clear();
            entry.next_seq = 1;
        }
        entry.updated_at = now_ts;
        (entry.session_id.clone(), entry.next_seq.saturating_sub(1))
    }

    /// Attempts to resume from `(session_id, last_seq)`.
    /// Returns `Some((events, latest_seq))` if `session_id` matches, buffer is not expired, and
    /// `last_seq` has not fallen behind the oldest retained event; otherwise `None` (full sync required).
    pub async fn resume_events(
        &self,
        user_id: &str,
        session_id: &str,
        last_seq: u64,
    ) -> Option<(Vec<BufferedEvent>, u64)> {
        let now_ts = crate::now();
        let map = self.replay.read().await;
        let entry = map.get(user_id)?;
        if entry.session_id != session_id || now_ts - entry.updated_at > REPLAY_TTL_SECS {
            return None;
        }
        let latest = entry.next_seq.saturating_sub(1);
        if last_seq > latest {
            return None;
        }
        if last_seq == latest {
            return Some((Vec::new(), latest));
        }
        let oldest = entry
            .events
            .front()
            .map(|e| e.seq)
            .unwrap_or(entry.next_seq);
        // If any event after `last_seq` was evicted, require a full sync.
        if last_seq + 1 < oldest {
            return None;
        }
        let missed: Vec<BufferedEvent> = entry
            .events
            .iter()
            .filter(|e| e.seq > last_seq)
            .cloned()
            .collect();
        Some((missed, latest))
    }

    #[cfg(test)]
    pub async fn expire_replay_for_test(&self, user_id: &str) {
        let mut map = self.replay.write().await;
        if let Some(entry) = map.get_mut(user_id) {
            entry.updated_at -= REPLAY_TTL_SECS + 10;
        }
    }

    /// Drops all registered WebSocket senders and replay buffer for a single user.
    pub async fn close_user(&self, user_id: &str) -> usize {
        self.replay.write().await.remove(user_id);
        let mut map = self.inner.write().await;
        map.remove(user_id).map(|v| v.len()).unwrap_or(0)
    }

    /// Drops all registered WebSocket senders so active socket tasks receive `None` and close cleanly.
    pub async fn close_all(&self) -> usize {
        let mut map = self.inner.write().await;
        let count = map.values().map(Vec::len).sum();
        map.clear();
        count
    }

    /// V07: Returns the current voice channel status and pre-Watch stream thumbnails.
    pub async fn get_voice_channel_status(&self, channel_id: &str) -> VoiceChannelStatus {
        self.voice_channel_status
            .read()
            .await
            .get(channel_id)
            .cloned()
            .unwrap_or_else(|| VoiceChannelStatus {
                channel_id: channel_id.to_string(),
                ..Default::default()
            })
    }

    /// V07: Sets or clears the voice channel status text.
    pub async fn set_voice_channel_status(
        &self,
        channel_id: &str,
        status: Option<String>,
        updated_by: &str,
    ) -> VoiceChannelStatus {
        let mut map = self.voice_channel_status.write().await;
        let entry = map
            .entry(channel_id.to_string())
            .or_insert_with(|| VoiceChannelStatus {
                channel_id: channel_id.to_string(),
                ..Default::default()
            });
        entry.status = status;
        entry.updated_by = Some(updated_by.to_string());
        entry.updated_at = Some(crate::now());
        entry.clone()
    }

    /// V07: Updates or clears a sharing user's pre-Watch stream preview thumbnail.
    pub async fn set_stream_thumbnail(
        &self,
        channel_id: &str,
        user_id: &str,
        data_url: Option<String>,
    ) -> VoiceChannelStatus {
        let mut map = self.voice_channel_status.write().await;
        let entry = map
            .entry(channel_id.to_string())
            .or_insert_with(|| VoiceChannelStatus {
                channel_id: channel_id.to_string(),
                ..Default::default()
            });
        match data_url {
            Some(url) => {
                entry.thumbnails.insert(
                    user_id.to_string(),
                    StreamThumbnail {
                        data_url: url,
                        updated_at: crate::now(),
                    },
                );
            }
            None => {
                entry.thumbnails.remove(user_id);
            }
        }
        entry.clone()
    }

    pub async fn clear_stream_thumbnail(&self, channel_id: &str, user_id: &str) {
        let mut map = self.voice_channel_status.write().await;
        if let Some(entry) = map.get_mut(channel_id) {
            entry.thumbnails.remove(user_id);
        }
    }

    pub async fn clear_all_stream_thumbnails(&self, channel_id: &str) {
        let mut map = self.voice_channel_status.write().await;
        if let Some(entry) = map.get_mut(channel_id) {
            entry.thumbnails.clear();
        }
    }

    pub async fn remove_voice_channel_status(&self, channel_id: &str) {
        self.voice_channel_status.write().await.remove(channel_id);
    }
}
