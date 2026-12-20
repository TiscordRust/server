//! Runtime regional destinations. Only installation owners can change endpoints.
use super::*;
use crate::{
    admin::{PanelUser, Role, record},
    runtime_config::{open, seal, wrap_secret},
};
use axum::{
    Json,
    extract::{Path as Param, State},
};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Node {
    region: String,
    country: String,
    public_url: String,
    control_url: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    secret: String,
    status: Status,
    max_rooms: u32,
}

fn owner(actor: &PanelUser) -> ApiResult<()> {
    if actor.role != Role::Owner {
        return Err(ApiError::Forbidden("installation owner required"));
    }
    Ok(())
}

impl Backend {
    pub(crate) async fn probe_control(&self) -> bool {
        let Some(client) = crate::livekit::client_for(self) else {
            return false;
        };
        // A filtered RoomService query verifies TLS and credentials without listing participants.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            client.list_rooms(vec!["tiscord-health-check".into()]),
        )
        .await;
        let success = matches!(result, Ok(Ok(_)));
        self.probe
            .store(if success { now() } else { -now() }, Ordering::Relaxed);
        success
    }
}

impl Registry {
    fn build_node(&self, id: &str, n: &Node) -> ApiResult<Backend> {
        if !valid_name(id)
            || id == DEFAULT
            || self.extras.contains_key(id)
            || n.country.len() != 2
            || !n.country.bytes().all(|v| v.is_ascii_uppercase())
            || n.region.trim().is_empty()
            || n.region.len() > 100
            || n.max_rooms == 0
            || !valid_origin(&n.public_url, "wss")
            || !valid_origin(&n.control_url, "https")
            || !valid_name(&n.key)
            || n.key == "devkey"
            || n.secret.len() < 32
            || n.secret.trim() != n.secret
        {
            return Err(ApiError::BadRequest(
                "invalid node ID, country, region, capacity, HTTPS/WSS origin or credentials",
            ));
        }
        let same = |a: &str, b: &str| url::Url::parse(a).ok() == url::Url::parse(b).ok();
        if self.all().iter().any(|b| {
            b.id != id
                && (b.key == n.key
                    || b.secret == n.secret
                    || same(&b.public_url, &n.public_url)
                    || same(&b.control_url, &n.control_url))
        }) {
            return Err(ApiError::Conflict(
                "use distinct endpoints and credentials for each region",
            ));
        }
        Ok(Backend {
            id: id.into(),
            region: n.region.clone(),
            country: n.country.clone(),
            public_url: n.public_url.clone(),
            control_url: n.control_url.clone(),
            key: n.key.clone(),
            secret: n.secret.clone(),
            status: n.status,
            max_rooms: n.max_rooms,
            probe: Arc::new(AtomicI64::new(-1)),
            webhook: Default::default(),
        })
    }

    pub(super) async fn load_managed(
        &self,
        db: &SqlitePool,
        config: &crate::config::Config,
    ) -> Result<(), String> {
        let rows: Vec<(String, String, String)> =
            sqlx::query_as("SELECT id,ciphertext,nonce FROM voice_nodes ORDER BY id")
                .fetch_all(db)
                .await
                .map_err(|_| "cannot read regional voice nodes")?;
        for (id, ct, nonce) in rows {
            let backend = open(
                wrap_secret(config),
                &format!("voice-node:{id}"),
                &ct,
                &nonce,
            )
            .and_then(|v| serde_json::from_str::<Node>(&v).ok())
            .and_then(|n| self.build_node(&id, &n).ok());
            if let Some(b) = backend {
                self.managed.write().unwrap().insert(id, b);
            } else {
                tracing::error!(%id,"voice node unavailable: check encryption key and unique endpoints");
            }
        }
        Ok(())
    }

    pub(super) fn monitor(&self) {
        let registry = self.clone();
        let enabled = |b: &Backend| {
            b.status != Status::Disabled && !b.control_url.is_empty() && b.key != "devkey"
        };
        for b in self.all().iter().filter(|b| enabled(b)) {
            b.probe.store(-1, Ordering::Relaxed);
        }
        tokio::spawn(async move {
            loop {
                let targets: Vec<_> = registry.all().into_iter().filter(enabled).collect();
                stream::iter(targets)
                    .for_each_concurrent(16, |b| async move {
                        b.probe_control().await;
                    })
                    .await;
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            }
        });
    }
}

pub(crate) async fn save_node(
    State(s): State<AppState>,
    actor: PanelUser,
    Param(id): Param<String>,
    Json(mut n): Json<Node>,
) -> ApiResult<Json<Value>> {
    owner(&actor)?;
    let registry = &s.config.media;
    let _guard = registry.changes.write().await;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let old = registry.managed.read().unwrap().get(&id).cloned();
    if old.is_none() && registry.managed.read().unwrap().len() >= 128 {
        return Err(ApiError::Conflict("regional node limit reached"));
    }
    let rooms: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM voice_room_backends WHERE backend_id=?")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await?;
    n.country = n.country.trim().to_ascii_uppercase();
    n.region = n.region.trim().into();
    if let Some(previous) = &old {
        if n.key.is_empty() && n.secret.is_empty() {
            n.key.clone_from(&previous.key);
            n.secret.clone_from(&previous.secret);
        }
        if (previous.public_url != n.public_url || previous.control_url != n.control_url)
            && previous.secret == n.secret
        {
            return Err(ApiError::BadRequest(
                "enter fresh credentials when changing endpoints",
            ));
        }
    }
    let mut backend = registry.build_node(&id, &n)?;
    let same = old.as_ref().is_some_and(|b| {
        b.key == backend.key
            && b.secret == backend.secret
            && b.public_url == backend.public_url
            && b.control_url == backend.control_url
    });
    if rooms > 0 && (!same || n.status == Status::Disabled) {
        return Err(ApiError::Conflict(
            "drain active rooms before disabling or replacing the destination",
        ));
    }
    if same && let Some(previous) = old {
        backend.probe = previous.probe;
        backend.webhook = previous.webhook;
    }
    let (ciphertext, nonce) = seal(
        wrap_secret(&s.config),
        &format!("voice-node:{id}"),
        &serde_json::to_string(&n).map_err(|_| ApiError::BadRequest("invalid node"))?,
    )?;
    sqlx::query("INSERT INTO voice_nodes(id,ciphertext,nonce) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET ciphertext=excluded.ciphertext,nonce=excluded.nonce")
        .bind(&id).bind(ciphertext).bind(nonce).execute(&mut *tx).await?;
    record(
        &mut tx,
        &actor,
        "voice.node.saved",
        &id,
        json!({"country":n.country,"status":n.status,"capacity":n.max_rooms}),
    )
    .await?;
    tx.commit().await?;
    registry.managed.write().unwrap().insert(id, backend);
    Ok(Json(json!({"ok":true})))
}

pub(crate) async fn delete_node(
    State(s): State<AppState>,
    actor: PanelUser,
    Param(id): Param<String>,
) -> ApiResult<Json<Value>> {
    owner(&actor)?;
    let registry = &s.config.media;
    let _guard = registry.changes.write().await;
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM voice_room_backends WHERE backend_id=?1
        UNION ALL SELECT 1 FROM voice_channel_backends WHERE backend_id=?1
        UNION ALL SELECT 1 FROM managed_hosts WHERE backend=?1
        UNION ALL SELECT 1 FROM media_peers WHERE backend=?1 AND revoked IS NULL)",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    if busy {
        return Err(ApiError::Conflict(
            "remove channel routes, hosts and peer bindings and wait for rooms to drain",
        ));
    }
    if sqlx::query("DELETE FROM voice_nodes WHERE id=?")
        .bind(&id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 0
    {
        return Err(ApiError::NotFound);
    }
    record(&mut tx, &actor, "voice.node.deleted", &id, json!({})).await?;
    tx.commit().await?;
    registry.managed.write().unwrap().remove(&id);
    Ok(Json(json!({"ok":true})))
}

pub(crate) async fn check_node(
    State(s): State<AppState>,
    actor: PanelUser,
    Param(id): Param<String>,
) -> ApiResult<Json<Value>> {
    owner(&actor)?;
    let b = s.config.media.backend(&id)?;
    Ok(Json(
        json!({"connected":b.probe_control().await,"last_webhook":b.webhook.load(Ordering::Relaxed)}),
    ))
}

pub(crate) async fn list_nodes(
    State(s): State<AppState>,
    actor: PanelUser,
) -> ApiResult<Json<Value>> {
    owner(&actor)?;
    let registry = &s.config.media;
    let rooms: HashMap<String, i64> = sqlx::query_as::<_, (String, i64)>(
        "SELECT backend_id, COUNT(*) FROM voice_room_backends GROUP BY backend_id",
    )
    .fetch_all(&s.db)
    .await?
    .into_iter()
    .collect();
    // Only managed hosts reporting counters have usage data. Missing is not zero.
    let month = crate::operations::current_month_utc(now());
    let samples = sqlx::query_as::<_, (String, i64, i64)>(
        "SELECT backend, accumulated_bytes, updated_at FROM regional_budgets
         WHERE period_month=? AND last_counter_bytes>0",
    )
    .bind(&month)
    .fetch_all(&s.db)
    .await?;
    let usage: HashMap<_, _> = samples
        .into_iter()
        .map(|(id, bytes, at)| (id, (bytes, at)))
        .collect();
    let rates: HashMap<String, i64> = sqlx::query_as::<_, (String, i64)>(
        "SELECT backend, SUM(json_extract(telemetry, '$.traffic_bps')) FROM managed_hosts
         WHERE backend IS NOT NULL AND telemetry_at >= ? AND json_valid(telemetry)
         GROUP BY backend HAVING COUNT(json_extract(telemetry, '$.traffic_bps')) > 0",
    )
    .bind(now() - 180)
    .fetch_all(&s.db)
    .await?
    .into_iter()
    .collect();
    let nodes: Vec<_> = registry.managed.read().unwrap().values().map(|b| {
        let checked = b.probe.load(Ordering::Relaxed);
        json!({
            "id": b.id, "country": b.country, "region": b.region, "max_rooms": b.max_rooms,
            "status": b.status, "public_url": b.public_url, "control_url": b.control_url,
            "healthy": b.healthy(), "rooms": rooms.get(&b.id).copied().unwrap_or_default(),
            "traffic_bytes": usage.get(&b.id).map(|v| v.0), "traffic_at": usage.get(&b.id).map(|v| v.1),
            "traffic_bps": rates.get(&b.id), "checked": checked.abs(),
            "last_webhook": b.webhook.load(Ordering::Relaxed)
        })
    }).collect();
    Ok(Json(json!({"nodes":nodes})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        router,
        tests::{admin_login, call, register, reserve_primary, test_state},
    };
    use axum::{Router, http::StatusCode, routing::post};

    async fn room_service() -> (String, tokio::task::JoinHandle<()>) {
        let api = Router::new().route(
            "/twirp/livekit.RoomService/ListRooms",
            post(async || {
                (
                    StatusCode::OK,
                    [("content-type", "application/protobuf")],
                    Vec::<u8>::new(),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        (format!("http://{address}"), task)
    }

    #[tokio::test]
    async fn two_regions_enforce_routing_capacity_and_isolate_outages() {
        let state = test_state().await;
        let app = router(state.clone());
        let (user, _) = register(&app, "voiceowner").await;
        reserve_primary(&state).await;
        let (_, guild) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&user),
            json!({"name":"World"}),
        )
        .await;
        let path = format!("/api/guilds/{}/channels", guild["id"].as_str().unwrap());
        let mut channels = Vec::new();
        for name in ["Tehran", "Berlin", "Overflow"] {
            let (st, channel) = call(
                &app,
                "POST",
                &path,
                Some(&user),
                json!({"kind":"voice","name":name}),
            )
            .await;
            assert!(st.is_success(), "{channel}");
            channels.push(channel["id"].as_str().unwrap().to_owned());
        }
        let panel = admin_login(&app, "voiceowner").await;
        let nodes = "/api/admin/voice/nodes";
        let node = |id: &str| {
            json!({"region":format!("{id} voice"),"country":id,"public_url":format!("wss://{id}.example.org"),
            "control_url":format!("https://{id}.example.org"),"key":format!("key_{id}"),"secret":id.repeat(20),"status":"active","max_rooms":1})
        };
        assert!(
            !call(&app, "PUT", &format!("{nodes}/ir"), Some(&user), node("ir"))
                .await
                .0
                .is_success()
        );
        for id in ["ir", "de"] {
            let (st, v) = call(
                &app,
                "PUT",
                &format!("{nodes}/{id}"),
                Some(&panel),
                node(id),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
        }
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("{nodes}/duplicate"),
                Some(&panel),
                node("ir")
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let (_, list) = call(&app, "GET", nodes, Some(&panel), Value::Null).await;
        assert_eq!(list["nodes"].as_array().unwrap().len(), 2);
        assert!(!list.to_string().contains("key_ir"));
        let ct: String = sqlx::query_scalar("SELECT ciphertext FROM voice_nodes WHERE id='ir'")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert!(!ct.contains(&"ir".repeat(20)));
        let registry = &state.config.media;
        registry.managed.write().unwrap().clear();
        registry
            .load_managed(&state.db, &state.config)
            .await
            .unwrap();
        let (a, b) = (&channels[0], &channels[1]);
        for (i, id) in channels.iter().enumerate() {
            let ids = if i == 0 {
                json!(["ir"])
            } else if i == 1 {
                json!(["de"])
            } else {
                json!(["ir", "de"])
            };
            let (st, v) = call(
                &app,
                "PUT",
                &format!("/api/admin/channels/{id}/regions"),
                Some(&panel),
                json!({"voice_backends":ids,"allow_default":false}),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
        }
        assert!(registry.assign(&state.db, a, true, None).await.is_err());
        assert!(
            registry
                .assign(&state.db, a, true, Some("de"))
                .await
                .is_err()
        );
        assert!(
            registry
                .assign(&state.db, a, true, Some("ir"))
                .await
                .is_err()
        );
        let (ir_url, ir_service) = room_service().await;
        let (de_url, de_service) = room_service().await;
        // Only the test doubles use HTTP. Panel inputs always require HTTPS.
        let mut ir = registry.backend("ir").unwrap();
        let mut de = registry.backend("de").unwrap();
        ir.control_url = ir_url;
        de.control_url = de_url;
        assert!(ir.probe_control().await && de.probe_control().await);
        let (first, second) = tokio::join!(
            registry.assign(&state.db, a, true, Some("ir")),
            registry.assign(&state.db, b, true, Some("de"))
        );
        let (one, two) = (first.unwrap(), second.unwrap());
        assert_eq!(one.0.country, "IR");
        assert_eq!(two.0.country, "DE");
        let (_, policy) = call(
            &app,
            "GET",
            &format!("/api/channels/{}/voice-policy", channels[2]),
            Some(&user),
            Value::Null,
        )
        .await;
        assert_eq!(policy["options"].as_array().unwrap().len(), 2);
        assert!(
            policy["options"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["available"] == false)
        );
        assert!(
            registry
                .assign(&state.db, &channels[2], true, Some("ir"))
                .await
                .is_err()
        );
        let mut drain = node("ir");
        drain["status"] = json!("draining");
        assert!(
            call(&app, "PUT", &format!("{nodes}/ir"), Some(&panel), drain)
                .await
                .0
                .is_success()
        );
        assert_eq!(
            registry
                .assign(&state.db, a, true, Some("ir"))
                .await
                .unwrap()
                .1,
            one.1
        );
        assert!(
            call(
                &app,
                "PUT",
                &format!("/api/admin/channels/{a}/regions"),
                Some(&panel),
                json!({"voice_backends":["de"],"allow_default":false})
            )
            .await
            .0
            .is_success()
        );
        assert!(
            registry
                .assign(&state.db, a, true, Some("de"))
                .await
                .is_err()
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("{nodes}/ir"),
                Some(&panel),
                Value::Null
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        ir_service.abort();
        let _ = ir_service.await;
        assert!(!ir.probe_control().await);
        assert!(
            registry
                .assign(&state.db, a, true, Some("ir"))
                .await
                .is_err()
        );
        assert_eq!(
            registry
                .assign(&state.db, b, true, Some("de"))
                .await
                .unwrap()
                .1,
            two.1
        );
        assert!(
            call(&app, "GET", "/api/me", Some(&user), Value::Null)
                .await
                .0
                .is_success()
        );
        let (_, pinned) = call(
            &app,
            "GET",
            &format!("/api/channels/{a}/voice-policy"),
            Some(&user),
            Value::Null,
        )
        .await;
        assert_eq!(pinned["current"]["id"], "ir");
        assert_eq!(pinned["current"]["available"], false);
        assert!(
            super::super::release(&state.db, "ir", &one.1, 0)
                .await
                .unwrap()
        );
        assert!(
            call(
                &app,
                "PUT",
                &format!("/api/admin/channels/{}/regions", channels[2]),
                Some(&panel),
                json!({"voice_backends":["de"],"allow_default":false})
            )
            .await
            .0
            .is_success()
        );
        assert!(
            call(
                &app,
                "DELETE",
                &format!("{nodes}/ir"),
                Some(&panel),
                Value::Null
            )
            .await
            .0
            .is_success()
        );
        assert!(registry.backend("ir").is_err());
        assert!(registry.backend("de").is_ok());
        de_service.abort();
    }
}
