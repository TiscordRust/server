use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::{
    media, router,
    tests::{call, register},
};

async fn send_event(
    app: &Router,
    backend: &media::Backend,
    event: &str,
    room: &str,
    user: &str,
) -> StatusCode {
    let body = json!({
        "event": event, "room": {"name": room}, "participant": {"identity": user}
    })
    .to_string();
    let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()));
    let jwt = livekit_api::access_token::AccessToken::with_api_key(&backend.key, &backend.secret)
        .with_sha256(&hash)
        .to_jwt()
        .unwrap();
    let request = Request::post("/api/livekit/webhook")
        .header("authorization", jwt)
        .body(Body::from(body))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn media_registry_pins_routes_and_rejects_misdirected_callbacks() {
    let mut state = crate::tests::legacy_guild_state().await;
    let app = router(state.clone());
    let (owner, uid) = register(&app, "regional_owner").await;
    let (outsider, _) = register(&app, "regional_other").await;
    crate::tests::reserve_primary(&state).await;
    let (_, guild) = call(
        &app,
        "POST",
        "/api/guilds",
        Some(&owner),
        json!({"name":"Media"}),
    )
    .await;
    let gid = guild["id"].as_str().unwrap();
    let path = format!("/api/guilds/{gid}/channels");
    let (_, channels) = call(&app, "GET", &path, Some(&owner), Value::Null).await;
    let cid = channels
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "voice")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let (_, other) = call(
        &app,
        "POST",
        &path,
        Some(&owner),
        json!({"name":"Second","kind":"voice"}),
    )
    .await;
    let second = other["id"].as_str().unwrap();

    let directory = std::env::temp_dir().join(crate::new_id());
    std::fs::create_dir(&directory).unwrap();
    let registry = directory.join("registry.json");
    std::fs::write(
        directory.join("edge.env"),
        format!(
            "LIVEKIT_API_KEY=testedge\nLIVEKIT_API_SECRET={}\n",
            crate::new_id()
        ),
    )
    .unwrap();
    let write = |status: &str, routes: Value| {
        let config = json!([{
            "id": "test", "region": "Test region", "status": status, "capabilities": ["guild_voice"],
            "public_url": "wss://edge.example.com", "control_url": "https://control.example.com",
            "credential_ref": "edge", "max_rooms": 1, "channels": routes
        }]);
        std::fs::write(&registry, config.to_string()).unwrap();
    };
    write("active", json!([cid, cid]));
    assert!(state.config.media.load(&registry).is_err());
    write("active", json!([cid, second]));
    state.config.media.load(&registry).unwrap();
    let app = router(state.clone());
    let endpoint = format!("/api/channels/{cid}/voice-token");
    let body = json!({"media_registry": 1, "backend_id": "test"});
    let policy = format!("/api/channels/{cid}/voice-policy");
    let (_, initial) = call(&app, "GET", &policy, Some(&owner), Value::Null).await;
    assert_eq!(initial["allowed"], json!([]));
    assert_eq!(initial["options"].as_array().unwrap().len(), 1);
    let panel = crate::tests::admin_login(&app, "regional_owner").await;
    assert_eq!(
        call(&app, "POST", &endpoint, Some(&owner), body.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    for id in [cid, second] {
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("{path}/{id}"),
                Some(&owner),
                json!({"voice_backends":["test"]})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let patch = format!("/api/admin/channels/{id}/regions");
        assert_eq!(
            call(
                &app,
                "PUT",
                &patch,
                Some(&panel),
                json!({"voice_backends":["bogus"]})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &patch,
                Some(&panel),
                json!({"voice_backends":["test"]})
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(&app, "POST", &endpoint, Some(&outsider), body.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let requests = (0..12).map(|_| call(&app, "POST", &endpoint, Some(&owner), body.clone()));
    let replies = futures_util::future::join_all(requests).await;
    let room = replies[0].1["room"].as_str().unwrap();
    let edge = &state.config.media.backend("test").unwrap();
    for (status, reply) in &replies {
        assert_eq!(*status, StatusCode::OK);
        assert_eq!(reply["room"], room);
        assert_eq!(reply["url"], "wss://edge.example.com");
        assert_eq!(reply["backend_id"], "test");
        assert!(!reply.to_string().contains("control.example.com"));
        assert!(!reply.to_string().contains(&edge.secret));
        let claims =
            livekit_api::access_token::TokenVerifier::with_api_key(&edge.key, &edge.secret)
                .verify(reply["token"].as_str().unwrap())
                .unwrap();
        assert_eq!(claims.video.room, room);
        assert!(reply["screen_ticket"].is_null());
        assert_eq!(reply["audio_only"], false);
        assert_eq!(reply["screen_transport"], "livekit");
        assert_eq!(
            claims.video.can_publish_sources,
            ["microphone", "camera", "screen_share", "screen_share_audio"]
        );
        assert_eq!(claims.video.can_publish_data, Some(true));
    }
    assert_eq!(
        call(&app, "POST", &endpoint, Some(&owner), Value::Null)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert!(
        state
            .config
            .media
            .assign(&state.db, second, true, Some("test"))
            .await
            .is_err()
    );
    let (legacy, legacy_room) = state
        .config
        .media
        .assign(&state.db, second, false, None)
        .await
        .unwrap();
    assert_eq!(legacy.id, "default");
    assert_eq!(
        state
            .config
            .media
            .assign(&state.db, second, true, None)
            .await
            .unwrap()
            .1,
        legacy_room
    );
    assert!(
        state
            .config
            .media
            .assign(&state.db, cid, true, Some("default"))
            .await
            .is_err()
    );
    let (_, active) = call(&app, "GET", &policy, Some(&owner), Value::Null).await;
    assert_eq!(active["current"]["id"], "test");
    let local = &state.config.media.default;
    assert_eq!(
        send_event(&app, edge, "room_finished", "call-unrelated", &uid).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_event(&app, edge, "room_finished", &legacy_room, &uid).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_event(&app, edge, "participant_joined", room, &uid).await,
        StatusCode::OK
    );
    assert_eq!(
        send_event(&app, local, "room_finished", room, &uid).await,
        StatusCode::FORBIDDEN
    );
    assert!(state.hub.voice_get(&uid).await.is_some());

    // A changed operator config must not move existing participants.
    let mut changed = state.config.media.clone();
    write("draining", json!([second]));
    changed.load(&registry).unwrap();
    assert_eq!(
        changed
            .assign(&state.db, cid, true, Some("test"))
            .await
            .unwrap()
            .1,
        room
    );
    assert_eq!(
        send_event(&app, local, "room_finished", &legacy_room, &uid).await,
        StatusCode::OK
    );
    assert!(
        changed
            .assign(&state.db, second, true, Some("test"))
            .await
            .is_err()
    );
    write("disabled", json!([]));
    changed.load(&registry).unwrap();
    assert!(
        changed
            .assign(&state.db, cid, true, Some("test"))
            .await
            .is_err()
    );
    assert_eq!(
        send_event(&app, edge, "room_finished", room, &uid).await,
        StatusCode::OK
    );
    assert!(state.hub.voice_get(&uid).await.is_none());
    let (_, next) = state
        .config
        .media
        .assign(&state.db, cid, true, Some("test"))
        .await
        .unwrap();
    assert_ne!(next, room);
    assert_eq!(
        send_event(&app, edge, "room_finished", room, &uid).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(media::current(&state, cid).await.unwrap().1, next);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn core_without_web_supports_chat_before_external_voice_is_attached() {
    let mut state = crate::tests::legacy_guild_state().await;
    state.config.web_dir.clear();
    state.config.media = media::Registry::external(Default::default(), "external".into());
    tokio::fs::create_dir_all(&state.config.upload_dir)
        .await
        .unwrap();
    let app = router(state.clone());
    assert_eq!(
        call(&app, "GET", "/readyz", None, Value::Null).await.0,
        StatusCode::OK
    );
    let response = app
        .clone()
        .oneshot(Request::get("/admin/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (owner, uid) = register(&app, "core_owner").await;
    crate::tests::reserve_primary(&state).await;
    let (_, guild) = call(
        &app,
        "POST",
        "/api/guilds",
        Some(&owner),
        json!({"name":"Media"}),
    )
    .await;
    let gid = guild["id"].as_str().unwrap();
    let path = format!("/api/guilds/{gid}/channels");
    let (_, channels) = call(&app, "GET", &path, Some(&owner), Value::Null).await;
    let cid = channels
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "voice")
        .unwrap()["id"]
        .as_str()
        .unwrap();

    let endpoint = format!("/api/channels/{cid}/voice-token");
    assert_eq!(
        call(&app, "POST", &endpoint, Some(&owner), json!({}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        call(&app, "GET", "/api/me", Some(&owner), Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    let panel = crate::tests::admin_login(&app, "core_owner").await;
    let secret = "s".repeat(40);
    let values = json!({"values": {
        "LIVEKIT_API_KEY":"external01", "LIVEKIT_API_SECRET":secret,
        "LIVEKIT_URL":"wss://voice.example.org", "LIVEKIT_HTTP_URL":"https://voice.example.org"
    }});
    let (status, result) = call(&app, "PUT", "/api/admin/config", Some(&panel), values).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert!(!result.to_string().contains(&secret));
    media::configure_external(&state.db, &mut state.config)
        .await
        .unwrap();
    let app = router(state.clone());
    let (status, result) = call(&app, "POST", &endpoint, Some(&owner), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["url"], "wss://voice.example.org");
    assert!(!result.to_string().contains(&secret));
    assert!(
        send_event(
            &app,
            &state.config.media.default,
            "participant_joined",
            result["room"].as_str().unwrap(),
            &uid
        )
        .await
        .is_success()
    );
    assert!(
        state
            .config
            .media
            .last_default_webhook
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    );
}
