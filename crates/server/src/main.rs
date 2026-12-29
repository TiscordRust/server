mod admin;
mod api;
mod auth;
mod bots;
mod calls;
mod channel_sync;
mod community;
mod config;
mod dm;
mod e2ee;
mod error;
mod games;
mod governance;
mod groups;
mod guild_extras;
mod hub;
mod hub_admin;
mod hybrid;
mod key_auth;
mod livekit;
mod media;
#[cfg(test)]
mod media_tests;
mod music;
mod music_bridge;
mod node_info;
mod notifications;
mod observability;
mod oidc;
mod openapi;
mod operations;
mod p2_features;
mod pagination;
mod parser;
mod passkey;
mod peers;
mod recovery;
mod remote;
mod rich;
mod roles;
mod runtime_config;
mod screen;
mod seed;
mod server_pro;
mod threads_bots_rpc;
mod totp;
mod unfurl;
mod unreads;
mod uploads;
mod user_totp;
mod voice_ingress;
mod webhooks;
mod writer;

use std::{
    net::SocketAddr,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderName, HeaderValue, Method, Request, header},
    middleware,
    routing::{delete, get, patch, post, put},
};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    services::ServeDir,
    trace::TraceLayer,
};

#[derive(Clone)]
pub struct AppState {
    hub_guard: std::sync::Arc<tokio::sync::RwLock<()>>,
    admin_sessions: admin::Sessions,
    pub db: SqlitePool,
    pub authority: Option<std::sync::Arc<tiscord_crypto::IdentityKeypair>>,
    pub config: config::Config,
    pub hub: hub::Hub,
    pub auth_limiter: auth::AuthRateLimiter,
    pub action_limiter: governance::ActionRateLimiter,
    pub unfurl_cache: unfurl::UnfurlCache,
    pub challenges: key_auth::ChallengeStore,
    pub acker: unreads::AckerBuffer,
    pub idempotency: unreads::IdempotencyStore,
    pub push: notifications::Push,
    pub obs: observability::Observability,
    pub passkey_challenges: passkey::PasskeyChallengeStore,
    pub oidc_states: oidc::OidcStateStore,
    pub music_bridge: music_bridge::MusicBridge,
    pub shutting_down: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

async fn healthz() -> impl axum::response::IntoResponse {
    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({ "status": "ok" })),
    )
}

async fn readyz(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> impl axum::response::IntoResponse {
    if state
        .shutting_down
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "status": "shutting_down",
                "checks": { "database": "draining", "storage": "draining" }
            })),
        );
    }

    let db_ok = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&state.db),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);

    let storage_ok = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::fs::metadata(&state.config.upload_dir),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(|m| m.is_dir() && !m.permissions().readonly())
    .unwrap_or(false);

    let ready = db_ok && storage_ok;
    let status = if ready {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        axum::Json(serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "checks": {
                "database": if db_ok { "ok" } else { "error" },
                "storage": if storage_ok { "ok" } else { "error" },
            }
        })),
    )
}

fn cors_layer(config: &config::Config) -> CorsLayer {
    let methods = [
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::PATCH,
        Method::DELETE,
        Method::OPTIONS,
    ];
    let headers = [
        header::AUTHORIZATION,
        header::CONTENT_TYPE,
        header::ACCEPT,
        HeaderName::from_static("idempotency-key"),
        observability::HEADER_REQUEST_ID.clone(),
    ];
    let allow_origin = if config.cors_origins.iter().any(|o| o == "*") {
        AllowOrigin::any()
    } else {
        let origins: Vec<HeaderValue> = config
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        AllowOrigin::list(origins)
    };
    CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods(methods)
        .allow_headers(headers)
        .expose_headers([observability::HEADER_REQUEST_ID.clone()])
}

async fn security_headers(
    req: Request<axum::body::Body>,
    next: middleware::Next,
) -> axum::response::Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    h.entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("strict-origin-when-cross-origin"));
    h.entry(HeaderName::from_static("permissions-policy"))
        .or_insert_with(|| {
            HeaderValue::from_static(
                "camera=(self), microphone=(self), display-capture=(self), geolocation=(), payment=(), usb=()",
            )
        });
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| {
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' https: http: data: blob:; font-src 'self' data:; media-src 'self' https: http: blob: mediastream:; connect-src 'self' https: http: wss: ws:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            )
        });
    res
}

pub fn router(state: AppState) -> Router {
    let cors = cors_layer(&state.config);

    // Log method + path only so query strings (e.g. legacy /ws?token=...) never hit logs.
    let trace = TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
        tracing::info_span!("http", method = %req.method(), path = %req.uri().path())
    });
    let (hub_api, hub_panel) = hub_admin::routes(&state);
    let public_api = Router::new()
        .route("/openapi.json", get(openapi::openapi_json))
        .route("/docs", get(openapi::swagger_docs_html))
        .route("/docs/app.js", get(openapi::swagger_docs_js))
        .route(
            "/peers/exchange",
            post(peers::exchange).layer(DefaultBodyLimit::max(320 * 1024)),
        )
        .route("/node/info", get(node_info::get_node_info))
        .route("/auth/register", post(api::register))
        .route("/auth/login", post(api::login))
        .route("/auth/logout", post(api::logout))
        .route("/auth/sessions", get(api::list_sessions))
        .route("/auth/sessions/{sid}", delete(api::revoke_session))
        .route("/auth/2fa/status", get(user_totp::status))
        .route("/auth/2fa/setup", post(user_totp::setup))
        .route("/auth/2fa/verify", post(user_totp::enable))
        .route("/auth/2fa/disable", post(user_totp::disable))
        .route(
            "/auth/passkey/register/options",
            post(passkey::register_options),
        )
        .route(
            "/auth/passkey/register/verify",
            post(passkey::register_verify),
        )
        .route("/auth/passkey/login/options", post(passkey::login_options))
        .route("/auth/passkey/login/verify", post(passkey::login_verify))
        .route("/auth/passkeys", get(passkey::list_passkeys))
        .route("/auth/passkeys/{cid}", delete(passkey::revoke_passkey))
        .route("/auth/sso/start", post(oidc::start_sso))
        .route("/auth/sso/link", post(oidc::start_link_sso))
        .route("/auth/sso/callback", post(oidc::callback_sso))
        .route("/auth/reset-password", post(recovery::reset))
        .route("/me/recovery-code", post(recovery::generate))
        .route("/auth/refresh", post(api::refresh))
        .route("/auth/key/challenge", post(key_auth::issue_challenge))
        .route("/auth/key/verify", post(key_auth::verify_key_auth))
        .route("/auth/key/link", post(key_auth::link_identity))
        .route(
            "/me/vault",
            get(key_auth::get_key_vault).put(key_auth::put_key_vault),
        )
        .route(
            "/e2ee/devices",
            get(e2ee::list_my_devices).post(e2ee::register_device),
        )
        .route("/e2ee/devices/{did}", delete(e2ee::revoke_device))
        .route("/e2ee/users/{uid}/devices", get(e2ee::get_user_devices))
        .route("/e2ee/key-packages", post(e2ee::upload_key_packages))
        .route("/e2ee/key-packages/claim", post(e2ee::claim_key_package))
        .route("/e2ee/groups/{gid}/commit", post(e2ee::commit_epoch))
        .route("/e2ee/groups/{gid}/state", get(e2ee::get_group_state))
        .route("/guilds/{id}/e2ee/devices", get(e2ee::guild_e2ee_devices))
        .route("/guilds/{id}/e2ee/admission", post(e2ee::request_admission))
        .route(
            "/guilds/{id}/e2ee/admissions/{did}",
            post(e2ee::decide_admission),
        )
        .route("/me/hybrid", get(hybrid::discover))
        .route(
            "/me",
            get(api::me)
                .patch(rich::update_profile)
                .delete(api::delete_my_account),
        )
        .route("/me/export", get(api::export_my_data))
        .route(
            "/me/privacy",
            get(p2_features::get_privacy).put(p2_features::update_privacy),
        )
        .route("/me/connections", get(p2_features::list_connections))
        .route(
            "/me/connections/{provider}",
            put(p2_features::upsert_connection).delete(p2_features::delete_connection),
        )
        .route(
            "/me/timed-status",
            get(p2_features::get_timed_status).put(p2_features::set_timed_status),
        )
        .route(
            "/me/rich-presence",
            get(threads_bots_rpc::get_rich_presence)
                .put(threads_bots_rpc::set_rich_presence)
                .delete(threads_bots_rpc::clear_rich_presence),
        )
        .route(
            "/bots/commands",
            post(threads_bots_rpc::register_slash_command),
        )
        .route(
            "/channels/{id}/interactions",
            get(threads_bots_rpc::list_channel_interactions)
                .post(threads_bots_rpc::invoke_interaction),
        )
        .route(
            "/channels/{id}/threads/private",
            post(threads_bots_rpc::create_channel_thread),
        )
        .route(
            "/threads/{tid}/state",
            patch(threads_bots_rpc::update_thread_state),
        )
        .route(
            "/guilds/{id}/search",
            get(p2_features::search_guild_messages),
        )
        .route(
            "/guilds/{id}/me/profile",
            get(p2_features::get_guild_profile).put(p2_features::update_guild_profile),
        )
        .route("/bookmarks", get(p2_features::list_bookmarks))
        .route(
            "/bookmarks/{mid}",
            put(p2_features::add_bookmark).delete(p2_features::remove_bookmark),
        )
        .route("/messages/{mid}/edits", get(p2_features::list_edit_history))
        .route("/channels/{id}/polls", post(p2_features::create_poll))
        .route("/polls/{pid}/vote", post(p2_features::vote_poll))
        .route("/polls/{pid}/close", post(p2_features::close_poll))
        .route(
            "/me/avatar",
            post(rich::upload_avatar)
                .delete(rich::delete_avatar)
                .layer(DefaultBodyLimit::max(rich::MAX_AVATAR_BYTES + 1024 * 1024)),
        )
        .route(
            "/me/banner",
            post(server_pro::upload_user_banner)
                .delete(server_pro::delete_user_banner)
                .layer(DefaultBodyLimit::max(
                    server_pro::MAX_BANNER_BYTES + 512 * 1024,
                )),
        )
        .route("/me/password", post(api::change_password))
        .route("/me/notifications", get(notifications::preferences))
        .route(
            "/me/notifications/{scope}/{target}",
            put(notifications::set_preference),
        )
        .route("/me/push/key", get(notifications::public_key))
        .route(
            "/me/push",
            put(notifications::subscribe).delete(notifications::unsubscribe),
        )
        .route("/instance/policy", get(governance::get_instance_policy))
        .route("/users/{id}/profile", get(api::profile_summary))
        .route("/users/{id}/avatar", get(rich::get_avatar))
        .route("/users/{id}/banner", get(server_pro::get_user_banner))
        .route("/guilds", get(api::list_guilds).post(api::create_guild))
        .route("/guilds/join", post(api::join_guild))
        .route("/guilds/invite-preview", get(api::preview_invite))
        .route(
            "/guilds/{id}/me/avatar",
            post(rich::upload_guild_avatar)
                .delete(rich::delete_guild_avatar)
                .layer(DefaultBodyLimit::max(rich::MAX_AVATAR_BYTES + 1024 * 1024)),
        )
        .route("/guild-avatars/{id}", get(rich::get_guild_avatar))
        .route("/stickers/{sid}", get(server_pro::get_sticker))
        .route("/templates/{code}", get(server_pro::get_template))
        .route("/templates/{code}/apply", post(server_pro::apply_template))
        .route("/guilds/{id}/leave", post(api::leave_guild))
        .route("/guilds/{id}/online", get(api::online_summary))
        .route("/emojis/{eid}", get(community::get_emoji))
        .route("/guilds/{id}/soundboard/play", post(community::play_sound))
        .route("/sounds/{sid}", get(community::get_sound))
        .route("/guilds/{id}/voice", get(api::voice_snapshot))
        .route("/guilds/{id}/voice/afk", post(community::move_self_afk))
        .route(
            "/guilds/{id}/voice/whisper/start",
            post(community::whisper_start),
        )
        .route(
            "/guilds/{id}/voice/whisper/stop",
            post(community::whisper_stop),
        )
        .route(
            "/channels/{id}/messages",
            get(api::list_messages).post(api::post_message),
        )
        .route(
            "/channels/{id}/messages/{mid}",
            patch(api::edit_message).delete(api::delete_message),
        )
        .route(
            "/channels/{id}/messages/{mid}/reactions",
            put(rich::toggle_channel_reaction),
        )
        .route(
            "/channels/{id}/messages/{mid}/thread",
            post(community::open_or_create_thread),
        )
        .route("/channels/{id}/pins", get(community::list_pins))
        .route(
            "/channels/{id}/pins/{mid}",
            put(community::pin_message).delete(community::unpin_message),
        )
        .route("/channels/{id}/threads", get(community::list_threads))
        .route("/webhooks/{id}/{token}", post(webhooks::execute_webhook))
        .route("/bots", get(bots::list_my_bots).post(bots::create_bot))
        .route("/bots/{id}", delete(bots::delete_bot))
        .route(
            "/bots/{id}/regenerate-token",
            post(bots::regenerate_bot_token),
        )
        .route("/bots/{id}/invite", post(bots::invite_bot_to_guild))
        .route("/bots/music-bridge", get(music_bridge::ws_upgrade))
        .route(
            "/bots/music-bridge/streams/{stream_id}",
            post(music_bridge::upload_stream).layer(DefaultBodyLimit::disable()),
        )
        .route("/guilds/{id}/apps", get(music::list_guild_apps))
        .route("/guilds/{id}/music/bot", put(music::set_music_bot))
        .route("/guilds/{id}/music/state", get(music::get_music_state))
        .route("/guilds/{id}/music/search", get(music::search_music))
        .route("/guilds/{id}/music/artists", get(music::search_artists))
        .route(
            "/guilds/{id}/music/artist-radio",
            post(music::start_artist_radio),
        )
        .route(
            "/guilds/{id}/music/queue",
            post(music::enqueue_music).delete(music::clear_queue),
        )
        .route(
            "/guilds/{id}/music/queue/{tid}",
            delete(music::remove_queue_track),
        )
        .route(
            "/guilds/{id}/music/queue/{tid}/move",
            post(music::move_queue_track),
        )
        .route("/guilds/{id}/music/control", post(music::control_music))
        .route(
            "/guilds/{id}/music/settings",
            patch(music::update_music_settings),
        )
        .route("/guilds/{id}/music/stream/{tid}", get(music::stream_track))
        .route("/guilds/{id}/music/playlists", post(music::create_playlist))
        .route(
            "/guilds/{id}/music/playlists/{pid}",
            delete(music::delete_playlist),
        )
        .route(
            "/guilds/{id}/music/playlists/{pid}/queue",
            post(music::queue_playlist),
        )
        .route(
            "/threads/{tid}/messages",
            get(community::list_thread_messages).post(community::post_thread_message),
        )
        .route("/channels/{id}/voice-preview", get(api::voice_preview))
        .route("/channels/{id}/voice-policy", get(api::voice_policy))
        .route("/channels/{id}/voice-token", post(api::voice_token))
        .route(
            "/channels/{id}/voice-status",
            get(api::get_voice_channel_status).put(api::set_voice_channel_status),
        )
        .route("/poke/{uid}", post(community::poke_user))
        .route("/friends", get(api::list_friends).post(api::friend_request))
        .route("/friends/{id}", delete(api::friend_remove))
        .route("/friends/{id}/accept", post(api::friend_accept))
        .route("/friends/{id}/close", put(api::friend_close))
        .route(
            "/blocks/{id}",
            post(dm::block_user).delete(dm::unblock_user),
        )
        .route("/dms", get(dm::list_conversations))
        .route(
            "/dms/{id}/messages",
            get(dm::list_dm_messages).post(dm::post_dm_message),
        )
        .route(
            "/dms/{id}/messages/{mid}",
            patch(dm::edit_dm_message).delete(dm::delete_dm_message),
        )
        .route(
            "/saved-messages",
            get(dm::list_saved_messages).post(dm::post_saved_message),
        )
        .route(
            "/groups",
            get(groups::list_groups).post(groups::create_group),
        )
        .route(
            "/groups/{id}",
            get(groups::get_group).patch(groups::update_group),
        )
        .route("/groups/{id}/members", post(groups::add_group_member))
        .route(
            "/groups/{id}/members/{uid}",
            delete(groups::remove_group_member),
        )
        .route(
            "/groups/{id}/messages",
            get(groups::list_group_messages).post(groups::post_group_message),
        )
        .route(
            "/groups/{id}/messages/{mid}",
            patch(groups::edit_group_message).delete(groups::delete_group_message),
        )
        .route(
            "/groups/{id}/messages/{mid}/reactions",
            put(groups::toggle_group_reaction),
        )
        .route("/groups/{id}/ack", post(groups::ack_group))
        .route("/groups/{id}/call-token", post(groups::group_call_token))
        .route("/unreads", get(unreads::get_unreads))
        .route("/channels/{id}/ack", post(unreads::ack_channel))
        .route("/dms/{id}/ack", post(unreads::ack_dm))
        .route("/guilds/{id}/ack", post(unreads::ack_guild))
        .route(
            "/dms/{id}/messages/{mid}/reactions",
            put(rich::toggle_dm_reaction),
        )
        .route(
            "/uploads",
            post(uploads::upload).layer(DefaultBodyLimit::max(
                uploads::MAX_UPLOAD_BYTES + 2 * 1024 * 1024,
            )),
        )
        .route("/uploads/{id}", get(uploads::download))
        .route("/uploads/{id}/preview", get(uploads::download_preview))
        .route("/link-preview", get(unfurl::preview))
        .route("/link-preview/image", get(unfurl::preview_image))
        .route("/games", get(games::list_games))
        .route("/games/{id}/icon", get(games::game_icon))
        .route("/calls", post(calls::start_call))
        .route("/calls/{id}/incoming", get(calls::incoming_call))
        .route("/calls/{id}/respond", post(calls::respond_call))
        .route("/calls/{id}/token", post(calls::call_token))
        .route("/calls/{id}/end", post(calls::end_call))
        .route(
            "/livekit/webhook",
            post(voice_ingress::handle_livekit_webhook),
        )
        .route("/remote/request", post(remote::request))
        .route("/remote/{id}/respond", post(remote::respond))
        .route("/remote/{id}/token", post(remote::token))
        .route("/remote/{id}/end", post(remote::end));

    let public = Router::new()
        .merge(hub_api)
        .nest("/api", public_api.clone())
        .nest("/api/v1", public_api)
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/ws", get(api::ws));
    let public = if state.config.web_dir.is_empty() {
        // Keep invite and message links on the API origin usable in browsers.
        let public = if let Ok(origin) = std::env::var("TISCORD_WEB_ORIGIN")
            && media::valid_origin(&origin, "https")
            && !state
                .config
                .key_origins
                .contains(&origin.trim_end_matches('/').to_lowercase())
        {
            public.route(
                "/",
                get(move |uri: axum::http::Uri| async move {
                    let suffix = uri.path_and_query().map_or("/", |v| v.as_str());
                    axum::response::Redirect::temporary(&format!(
                        "{}{suffix}",
                        origin.trim_end_matches('/')
                    ))
                }),
            )
        } else {
            public
        };
        // Ensure unmatched 404 responses (e.g. newer client calling an unknown /api route)
        // still pass through CorsLayer so desktop WebViews see 404 instead of a network error.
        public.fallback(|| async { axum::http::StatusCode::NOT_FOUND })
    } else {
        public.fallback_service(ServeDir::new(state.config.web_dir.clone()))
    }
    .layer(cors);
    // Admin console, Hub delegation, Host Agent, and Prometheus /metrics are non-browser/internal:
    // never attach CORS to them.
    Router::new()
        .merge(admin::routes())
        .merge(hub_panel)
        .route("/metrics", get(observability::metrics_handler))
        .merge(public)
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            observability::middleware,
        ))
        .layer(trace)
        .with_state(state)
}

pub async fn connect(url: &str) -> Result<SqlitePool, sqlx::Error> {
    let opts = SqliteConnectOptions::from_str(url)?
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    games::seed_games(&pool).await?;
    roles::backfill_guild_roles(&pool).await?;
    governance::init_instance_settings(&pool).await?;
    Ok(pool)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "tiscord_server=info,tower_http=info".into()),
        )
        .init();
    let mut config = config::Config::from_env();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.as_slice() == ["replica-version"] {
        println!("tiscord-replica-v1");
        return Ok(());
    }
    let code = args.as_slice() == ["admin-code"];
    let admin = code || args.first().is_some_and(|arg| arg == "peer");
    if !args.is_empty() && !admin {
        return Err(format!("unrecognized command: {}", args.join(" ")).into());
    }
    let options = SqliteConnectOptions::from_str(&config.database_url)?
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let _lease = writer::acquire(options.get_filename(), admin)?;
    if admin {
        let db = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await?;
        if code {
            println!("{}", admin::issue_code(&db).await?);
        } else {
            media::configure(&db, &mut config).await?;
            println!("{}", peers::command(&db, &config.media, &args[1..]).await?);
        }
        return Ok(());
    }
    if config.jwt_secret == "dev-secret-change-me" {
        tracing::warn!("TISCORD_JWT_SECRET is not set; using an insecure development secret");
    }
    let db = connect(&config.database_url).await?;
    media::configure(&db, &mut config).await?;
    tokio::fs::create_dir_all(&config.upload_dir).await?;
    node_info::init_node_info(&db, &config).await?;
    let authority = match std::env::var_os("TISCORD_PEER_KEY_FILE") {
        Some(path) => Some(peers::authority(&db, std::path::Path::new(&path)).await?),
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(&config.bind).await?;
    tracing::info!("tiscord listening on {}", config.bind);
    let music_bridge = music_bridge::MusicBridge::new();
    let mut state = AppState {
        db,
        authority,
        config,
        hub: hub::Hub::default(),
        auth_limiter: auth::AuthRateLimiter::default(),
        hub_guard: Default::default(),
        admin_sessions: admin::Sessions::default(),
        action_limiter: governance::ActionRateLimiter::default(),
        unfurl_cache: unfurl::UnfurlCache::default(),
        challenges: key_auth::ChallengeStore::default(),
        acker: unreads::AckerBuffer::default(),
        idempotency: unreads::IdempotencyStore::default(),
        push: notifications::Push::default(),
        obs: observability::Observability::default(),
        passkey_challenges: passkey::PasskeyChallengeStore::default(),
        oidc_states: oidc::OidcStateStore::default(),
        music_bridge,
        shutting_down: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    notifications::Push::initialize(&mut state).await?;
    if let Err(err) = runtime_config::apply_all(&state).await {
        tracing::warn!("failed to apply runtime config overrides: {err:?}");
    }
    seed::bootstrap_default_instance(&state).await;
    media::spawn_reaper(state.clone());
    uploads::spawn_orphan_reaper(state.clone());
    unreads::spawn_acker_flusher(state.clone());
    serve_with_graceful_shutdown(
        listener,
        state,
        shutdown_signal(),
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(5),
    )
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!("failed to install Ctrl+C handler: {e}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::error!("failed to install SIGTERM handler: {e}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("SIGINT received; initiating graceful shutdown"),
        _ = terminate => tracing::info!("SIGTERM received; initiating graceful shutdown"),
    }
}

async fn flush_acker_bounded(
    state: &AppState,
    timeout: std::time::Duration,
) -> Result<usize, String> {
    match tokio::time::timeout(timeout, state.acker.flush_to_db(&state.db)).await {
        Ok(Ok(count)) => {
            tracing::info!(
                flushed_acks = count,
                "flushed pending AckerBuffer entries before exit"
            );
            Ok(count)
        }
        Ok(Err(e)) => {
            let msg = format!("failed to flush AckerBuffer on shutdown: {e:?}");
            tracing::error!("{msg}");
            Err(msg)
        }
        Err(_) => {
            let msg = format!(
                "timed out flushing AckerBuffer after {}ms",
                timeout.as_millis()
            );
            tracing::error!("{msg}");
            Err(msg)
        }
    }
}

async fn serve_with_graceful_shutdown<F>(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: F,
    drain_timeout: std::time::Duration,
    flush_timeout: std::time::Duration,
) -> Result<usize, Box<dyn std::error::Error>>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let shutdown_hub = state.hub.clone();
    let shutdown_flag = state.shutting_down.clone();
    let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<()>();
    let server = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            router(state.clone()).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown.await;
            shutdown_flag.store(true, std::sync::atomic::Ordering::Relaxed);
            let closed = shutdown_hub.close_all().await;
            tracing::info!(
                closed_websockets = closed,
                "stopped accepting connections and closed active WebSockets"
            );
            let _ = sig_tx.send(());
        }),
    );

    tokio::pin!(server);
    let mut sig_rx = sig_rx;
    let serve_result = tokio::select! {
        res = &mut server => res,
        _ = &mut sig_rx => {
            match tokio::time::timeout(drain_timeout, &mut server).await {
                Ok(res) => res,
                Err(_) => {
                    tracing::warn!(
                        drain_timeout_ms = drain_timeout.as_millis() as u64,
                        "graceful connection drain timed out; forcing shutdown"
                    );
                    Ok(())
                }
            }
        }
    };

    let flush_result = flush_acker_bounded(&state, flush_timeout).await;
    serve_result?;
    match flush_result {
        Ok(flushed) => Ok(flushed),
        Err(msg) => Err(std::io::Error::other(msg).into()),
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;

    pub(super) async fn test_state() -> AppState {
        let path = std::env::temp_dir().join(format!("tiscord-test-{}.db", new_id()));
        let uploads = std::env::temp_dir().join(format!("tiscord-uploads-{}", new_id()));
        let mut config = config::Config::from_env();
        config.database_url = format!("sqlite://{}?mode=rwc", path.display());
        config.key_origins = vec![
            "https://iran.tiscord.local".into(),
            "https://ir.example".into(),
        ];
        config.web_dir = "does-not-exist".into();
        config.upload_dir = uploads.display().to_string();
        config.media.default.control_url = String::new(); // disabled unless a test mounts a mock LiveKit
        config.seed_default_guild = false;
        let db = connect(&config.database_url).await.unwrap();
        node_info::init_node_info(&db, &config).await.unwrap();
        let music_bridge = music_bridge::MusicBridge::new();
        AppState {
            db,
            authority: None,
            config,
            hub: hub::Hub::default(),
            auth_limiter: auth::AuthRateLimiter::default(),
            hub_guard: Default::default(),
            admin_sessions: admin::Sessions::default(),
            action_limiter: governance::ActionRateLimiter::default(),
            unfurl_cache: unfurl::UnfurlCache::default(),
            challenges: key_auth::ChallengeStore::default(),
            acker: unreads::AckerBuffer::default(),
            idempotency: unreads::IdempotencyStore::default(),
            push: notifications::Push::default(),
            obs: observability::Observability::default(),
            passkey_challenges: passkey::PasskeyChallengeStore::default(),
            oidc_states: oidc::OidcStateStore::default(),
            music_bridge,
            shutting_down: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    // Keep pre-upgrade feature tests (FTS, bots, webhooks, hybrid, etc.) on
    // isolated legacy rows. Production has no switch for constructing these.
    pub(super) async fn legacy_guild_state() -> AppState {
        let s = test_state().await;
        sqlx::query("DROP TRIGGER require_guild_encryption")
            .execute(&s.db)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER fixture_plain AFTER INSERT ON guilds BEGIN
          UPDATE guilds SET is_encrypted=0,e2ee_suite=NULL WHERE id=NEW.id;
          END",
        )
        .execute(&s.db)
        .await
        .unwrap();
        s
    }

    // Seed a sender already enrolled in an epoch. Exercise real envelope signing,
    // message authorization and attachment ownership independently of onboarding.
    async fn encrypted_fixture(
        s: &AppState,
        user: &str,
        group: &str,
    ) -> impl Fn(u64) -> Value + use<> {
        use tiscord_crypto::{
            ed25519_sign, encrypt_group_message, generate_identity_keypair, random_bytes,
        };
        let key = generate_identity_keypair().unwrap();
        let secret = random_bytes::<32>().unwrap();
        let device = new_id();
        let user = user.to_owned();
        let group = group.to_owned();
        sqlx::query("INSERT INTO user_devices(id,user_id,sign_pubkey,xwing_pubkey,identity_sig,created_at,last_seen_at) VALUES(?,?,?,'fixture','fixture',0,0)")
          .bind(&device).bind(&user).bind(&key.public_b64).execute(&s.db).await.unwrap();
        sqlx::query("INSERT INTO e2ee_groups(group_id,scope,epoch,created_at,updated_at,checked_revision) SELECT ?,'dm',1,0,0,revision FROM e2ee_policy")
          .bind(&group).execute(&s.db).await.unwrap();
        sqlx::query("INSERT INTO e2ee_commits(id,group_id,epoch,committer_user_id,committer_device_id,roster_json,roster_hash,wraps_hash,signature,created_at) VALUES(?1,?1,1,?2,?3,'[]','','','',0)")
          .bind(&group).bind(&user).bind(&device).execute(&s.db).await.unwrap();
        sqlx::query("INSERT INTO e2ee_wraps(commit_id,group_id,epoch,target_device_id,xwing_ct,wrapped_secret) VALUES(?1,?1,1,?2,'','')")
            .bind(&group)
            .bind(&device)
            .execute(&s.db)
            .await
            .unwrap();
        move |counter| {
            let env = encrypt_group_message(
                &secret,
                &group,
                1,
                &device,
                counter,
                br#"{"v":1,"text":"fixture"}"#,
            )
            .unwrap();
            let bytes = json!([
                "tiscord-message-v1",
                group,
                user,
                env.e,
                env.d,
                env.c,
                env.salt,
                env.n,
                env.ct
            ])
            .to_string();
            let mut out = json!(env);
            out["sig"] = json!(ed25519_sign(&key.secret_b64, bytes.as_bytes()).unwrap());
            json!({"content":out.to_string(),"encryption_version":1,"e2ee_epoch":1,"sender_device_id":device})
        }
    }

    #[tokio::test]
    async fn upgrade_preserves_pre_encryption_history() {
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let migrations = sqlx::migrate!("./migrations");
        for m in migrations.iter().filter(|m| m.version < 45) {
            sqlx::raw_sql(m.sql.clone()).execute(&db).await.unwrap();
        }
        sqlx::raw_sql("
        INSERT INTO users(id,username,password_hash,created_at) VALUES('u','user','secret',0);
        INSERT INTO guilds(id,name,owner_id,invite_code,created_at) VALUES('g','G','u','private',0);
        INSERT INTO channels(id,guild_id,name,kind,created_at) VALUES('c','g','test','text',0);
        INSERT INTO messages(id,channel_id,author_id,content,created_at) VALUES('m','c','u','history',0);
        INSERT INTO threads(id,guild_id,channel_id,parent_message_id,name,created_by,created_at) VALUES('t','g','c','m','topic','u',0);
        INSERT INTO thread_messages(id,thread_id,author_id,content,created_at) VALUES('r','t','u','history',0);
        INSERT INTO dm_groups(id,name,owner_id,created_at) VALUES('d','G','u',0);
        INSERT INTO dm_group_messages(id,group_id,author_id,content,created_at) VALUES('b','d','u','history',0);
        INSERT INTO dm_messages(id,sender_id,recipient_id,content,created_at) VALUES('s','u','u','note',0);
        ").execute(&db).await.unwrap();
        sqlx::raw_sql(include_str!("../migrations/0045_required_encryption.sql"))
            .execute(&db)
            .await
            .unwrap();
        for query in [
            "SELECT content,legacy_plaintext FROM messages",
            "SELECT content,legacy_plaintext FROM thread_messages",
            "SELECT content,legacy_plaintext FROM dm_group_messages",
        ] {
            let row: (String, bool) = sqlx::query_as(query).fetch_one(&db).await.unwrap();
            assert_eq!(row, ("history".into(), true));
        }
        let row:(String,String,bool)=sqlx::query_as("SELECT m.content,g.e2ee_suite,g.is_encrypted AND d.is_encrypted FROM dm_messages m,guilds g,dm_groups d").fetch_one(&db).await.unwrap();
        assert_eq!(
            row,
            ("note".into(), tiscord_crypto::CIPHERSUITE_ID.into(), true)
        );
    }

    #[tokio::test]
    async fn required_even_when_old_client_opts_out() {
        let s = test_state().await;
        let app = router(s.clone());
        let (token, _) = register(&app, "required_user").await;
        reserve_primary(&s).await;
        let (status, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&token),
            json!({"name":"Required","is_encrypted":false}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{g}");
        assert_eq!(g["is_encrypted"], true);
        let id: String =
            sqlx::query_scalar("SELECT id FROM channels WHERE guild_id=? AND kind='text' LIMIT 1")
                .bind(g["id"].as_str().unwrap())
                .fetch_one(&s.db)
                .await
                .unwrap();
        for path in [
            "/api/saved-messages".to_string(),
            format!("/api/channels/{id}/messages"),
        ] {
            assert_eq!(
                call(
                    &app,
                    "POST",
                    &path,
                    Some(&token),
                    json!({"content":"plaintext"})
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
        }
    }

    // Exercise ordinary guild management with a separate Hub on the installation.
    pub(super) async fn reserve_primary(s: &AppState) {
        sqlx::query(
            "INSERT INTO guilds (id,name,owner_id,invite_code,created_at)
          SELECT 'reserved','Hub',instance_owner_id,'reserved',0 FROM app_settings WHERE id=1",
        )
        .execute(&s.db)
        .await
        .unwrap();
        sqlx::query("UPDATE app_settings SET primary_guild_id='reserved' WHERE id=1")
            .execute(&s.db)
            .await
            .unwrap();
    }

    pub(super) async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let res = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    pub(super) async fn register(app: &Router, name: &str) -> (String, String) {
        let (st, v) = call(
            app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": name, "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        (
            v["token"].as_str().unwrap().into(),
            v["user"]["id"].as_str().unwrap().into(),
        )
    }

    pub(super) async fn admin_login(app: &Router, username: &str) -> String {
        let (st, res) = call(
            app,
            "POST",
            "/api/admin/session",
            None,
            json!({"username": username, "password":"password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{res}");
        res["token"].as_str().unwrap().into()
    }

    #[tokio::test]
    async fn panel_sessions_are_scoped_revocable_and_bound_to_the_installation() {
        let state = test_state().await;
        let app = router(state.clone());
        let (chat, uid) = register(&app, "operator").await;
        let (other_token, other) = register(&app, "other").await;
        let (_, hub) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&chat),
            json!({"name":"Hub"}),
        )
        .await;
        let gid = hub["id"].as_str().unwrap();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&other_token),
            json!({"code":hub["invite_code"]}),
        )
        .await;
        let panel = admin_login(&app, "operator").await;
        // Non-owner cannot transfer guild ownership via chat API (standard guild RBAC).
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{gid}/transfer"),
                Some(&other_token),
                json!({"target_user_id":other,"password":"password123"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Guild owner can manage the Primary Hub via panel delegation as well.
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/hub/guilds/{gid}/transfer"),
                Some(&panel),
                json!({"target_user_id":other,"password":"password123"})
            )
            .await
            .0,
            StatusCode::OK
        );
        let login = "/api/admin/session";
        let overview = "/api/admin/overview";
        assert_eq!(
            call(
                &app,
                "POST",
                login,
                None,
                json!({"username":"other","password":"password123"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "GET", overview, Some(&chat), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                "/api/admin/node",
                Some(&chat),
                json!({"name":"X"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let token = admin_login(&app, "operator").await;
        assert_eq!(
            call(&app, "GET", "/api/me", Some(&token), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&token),
                json!({"max_upload_mb":51})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&token),
                json!({"max_upload_mb":8})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (status, data) = call(&app, "GET", overview, Some(&token), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data["settings"]["instance_owner_id"], uid);
        assert_eq!(data["settings"]["max_upload_mb"], 8);
        assert_eq!(data["events"].as_array().unwrap().len(), 2);
        assert!(
            !data
                .to_string()
                .contains(&state.config.media.default.secret)
        );
        assert_eq!(
            call(&app, "DELETE", login, Some(&token), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", overview, Some(&token), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let code = admin::issue_code(&state.db).await.unwrap();
        let (st, res) = call(&app, "POST", login, None, json!({"code":code})).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(&app, "POST", login, None, json!({"code":code}))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        sqlx::query("UPDATE users SET session_version=session_version+1 WHERE id=?")
            .bind(uid)
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(
            call(&app, "GET", overview, res["token"].as_str(), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn scoped_preferences_and_server_avatars_stay_local_to_the_account_and_guild() {
        let state = test_state().await;
        let app = router(state.clone());
        let (alice, alice_id) = register(&app, "prefs_alice").await;
        let (bob, _) = register(&app, "prefs_bob").await;
        reserve_primary(&state).await;
        let (_, guild) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&alice),
            json!({"name": "Profiles"}),
        )
        .await;
        let guild_id = guild["id"].as_str().unwrap();
        let (_, channel) = call(
            &app,
            "POST",
            &format!("/api/guilds/{guild_id}/channels"),
            Some(&alice),
            json!({"name": "test-notifications", "kind": "text"}),
        )
        .await;
        let channel_id = channel["id"].as_str().unwrap();
        let scope = format!("/api/me/notifications/channel/{channel_id}");
        assert_eq!(
            call(&app, "PUT", &scope, Some(&bob), json!({"mode": "all"}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "PUT", &scope, Some(&alice), json!({"mode": "mute"}))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/me/notifications",
                Some(&alice),
                Value::Null
            )
            .await
            .1,
            json!([{"scope":"channel", "target_id":channel_id, "mode":"mute"}])
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/me/notifications",
                Some(&bob),
                Value::Null
            )
            .await
            .1,
            json!([])
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &scope,
                Some(&alice),
                json!({"mode": "inherit"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/me/notifications",
                Some(&alice),
                Value::Null
            )
            .await
            .1,
            json!([])
        );

        let avatar_path = format!("/api/guilds/{guild_id}/me/avatar");
        let mut png = Vec::new();
        image::DynamicImage::new_rgb8(32, 32)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let upload = |token: &str| {
            let mut body = b"--avatar\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\r\n".to_vec();
            body.extend_from_slice(&png);
            body.extend_from_slice(b"\r\n--avatar--\r\n");
            Request::builder()
                .method("POST")
                .uri(&avatar_path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "multipart/form-data; boundary=avatar")
                .body(Body::from(body))
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(upload(&bob)).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let response = app.clone().oneshot(upload(&alice)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let result: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let key = result["guild_avatar_key"].as_str().unwrap();
        let media = format!("/api/guild-avatars/{key}");
        let response = app
            .clone()
            .oneshot(Request::builder().uri(&media).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            png
        );
        let (_, members) = call(
            &app,
            "GET",
            &format!("/api/guilds/{guild_id}/members"),
            Some(&alice),
            Value::Null,
        )
        .await;
        assert_eq!(members[0]["id"], alice_id);
        assert_eq!(members[0]["guild_avatar_key"], key);
        assert!(members[0]["avatar_updated_at"].is_null());
        assert_eq!(
            call(&app, "DELETE", &avatar_path, Some(&alice), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", &media, None, Value::Null).await.0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn background_call_survives_until_callee_opens_the_notification() {
        let state = test_state().await;
        let app = router(state.clone());
        let (alice, alice_id) = register(&app, "ring_alice").await;
        let (bob, bob_id) = register(&app, "ring_bob").await;
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&alice),
            json!({"username":"ring_bob"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{alice_id}/accept"),
            Some(&bob),
            Value::Null,
        )
        .await;
        // The worker is disabled in this test. Store a subscription so the call can ring while Bob is offline.
        sqlx::query("INSERT INTO push_subscriptions (endpoint, user_id, session_version, subscription, updated_at)
            SELECT 'endpoint', id, session_version, '{}', ? FROM users WHERE id = ?")
            .bind(now()).bind(&bob_id).execute(&state.db).await.unwrap();
        let (status, offer) = call(
            &app,
            "POST",
            "/api/calls",
            Some(&alice),
            json!({"peer_id": bob_id}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{offer}");
        let id = offer["id"].as_str().unwrap();
        let incoming = format!("/api/calls/{id}/incoming");
        crate::calls::end_calls_for_user(&state, &bob_id)
            .await
            .unwrap();
        assert_eq!(
            call(&app, "GET", &incoming, Some(&alice), Value::Null)
                .await
                .1,
            Value::Null
        );
        assert_eq!(
            call(&app, "GET", &incoming, Some(&bob), Value::Null)
                .await
                .1["id"],
            id
        );
        sqlx::query("UPDATE dm_calls SET created_at = 0 WHERE id = ?")
            .bind(id)
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(
            call(&app, "GET", &incoming, Some(&bob), Value::Null)
                .await
                .1,
            Value::Null
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/calls/{id}/respond"),
                Some(&bob),
                json!({"accept":true})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn web_push_keys_persist_and_subscriptions_belong_to_the_account() {
        let mut state = test_state().await;
        notifications::Push::initialize(&mut state).await.unwrap();
        let app = router(state.clone());
        let (alice, alice_id) = register(&app, "push_alice").await;
        let (bob, _) = register(&app, "push_bob").await;
        let (_, first_key) = call(&app, "GET", "/api/me/push/key", Some(&alice), Value::Null).await;
        assert_eq!(
            tiscord_crypto::b64u_decode(first_key["public_key"].as_str().unwrap())
                .unwrap()
                .len(),
            65
        );
        notifications::Push::initialize(&mut state).await.unwrap();
        let app = router(state.clone());
        let (_, next_key) = call(&app, "GET", "/api/me/push/key", Some(&alice), Value::Null).await;
        assert_eq!(first_key, next_key);

        let endpoint = "https://fcm.googleapis.com/fcm/send/testing";
        let agent = webpush::UserAgent::generate();
        let subscription = agent.subscription(endpoint);
        let rejected = agent.subscription("https://127.0.0.1/push");
        assert_eq!(
            call(&app, "PUT", "/api/me/push", Some(&alice), json!(rejected))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/me/push",
                Some(&alice),
                json!(subscription)
            )
            .await
            .0,
            StatusCode::OK
        );
        call(
            &app,
            "DELETE",
            "/api/me/push",
            Some(&bob),
            json!({"endpoint":endpoint}),
        )
        .await;
        let owner: String =
            sqlx::query_scalar("SELECT user_id FROM push_subscriptions WHERE endpoint = ?")
                .bind(endpoint)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(owner, alice_id);
        call(
            &app,
            "DELETE",
            "/api/me/push",
            Some(&alice),
            json!({"endpoint":endpoint}),
        )
        .await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM push_subscriptions")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn guild_text_voice_flow() {
        let state = legacy_guild_state().await;
        let app = router(state);
        let (ta, _) = register(&app, "alice").await;
        let (tb, _) = register(&app, "bob").await;
        let (st, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "Clan"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let gid = g["id"].as_str().unwrap();
        // outsider cannot see channels
        let (st, _) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": g["invite_code"]}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&tb),
            Value::Null,
        )
        .await;
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let voice = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "voice")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&tb),
            json!({"content": "hi"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (_, hist) = call(
            &app,
            "GET",
            &format!("/api/channels/{text}/messages"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(hist[0]["content"], "hi");
        assert_eq!(hist[0]["author"], "bob");
        let (st, t) = call(
            &app,
            "POST",
            &format!("/api/channels/{voice}/voice-token"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(t["token"].as_str().unwrap().split('.').count() == 3);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/voice-token"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn remote_desktop_requires_mutual_close_and_consent() {
        let state = test_state().await;
        let hub = state.hub.clone();
        let app = router(state);
        let (ta, ida) = register(&app, "alice").await;
        let (tb, idb) = register(&app, "bob").await;
        let _host_ws = hub.register(&idb).await; // bob is online
        let _ctrl_ws = hub.register(&ida).await;

        // not friends at all
        let (st, _) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // friends, but not close
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "bob"}),
        )
        .await;
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/friends/{ida}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Retrying the same request cannot consent for the other person.
        for _ in 0..2 {
            let (st, request) = call(
                &app,
                "PUT",
                &format!("/api/friends/{idb}/close"),
                Some(&ta),
                json!({"close":true}),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(request["mutual"], false);
        }
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/friends/{ida}/close"),
            Some(&tb),
            json!({"close":false}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (_, list) = call(&app, "GET", "/api/friends", Some(&ta), Value::Null).await;
        assert_eq!(list["friends"][0]["close"], false);
        assert_eq!(list["friends"][0]["close_back"], false);

        // one-sided close is still not enough
        call(
            &app,
            "PUT",
            &format!("/api/friends/{idb}/close"),
            Some(&ta),
            json!({"close": true}),
        )
        .await;
        let (st, _) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // mutual close: request goes through but nothing is active until the host accepts
        call(
            &app,
            "PUT",
            &format!("/api/friends/{ida}/close"),
            Some(&tb),
            json!({"close": true}),
        )
        .await;
        let (st, r) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        let sid = r["id"].as_str().unwrap().to_string();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "no token before consent");

        // the controller cannot approve their own request
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/respond"),
            Some(&ta),
            json!({"accept": true, "mode": "control"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // host accepts view-only
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/respond"),
            Some(&tb),
            json!({"accept": true, "mode": "view"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, t) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(t["role"], "controller");
        assert_eq!(t["mode"], "view");
        let (st, t) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(t["role"], "host");

        // a fresh request (e.g. after a client restart) supersedes the open session
        let (st, r2) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r2}");
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "superseded session is ended");
        let sid = r2["id"].as_str().unwrap().to_string();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "new session still needs consent");
        call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/respond"),
            Some(&tb),
            json!({"accept": true, "mode": "view"}),
        )
        .await;

        // revoking Close Friend kills the session immediately
        call(
            &app,
            "PUT",
            &format!("/api/friends/{ida}/close"),
            Some(&tb),
            json!({"close": false}),
        )
        .await;
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn remote_host_can_deny_and_offline_host_is_rejected() {
        let state = test_state().await;
        let hub = state.hub.clone();
        let app = router(state);
        let (ta, ida) = register(&app, "carol").await;
        let (tb, idb) = register(&app, "dave").await;
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "dave"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{ida}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        call(
            &app,
            "PUT",
            &format!("/api/friends/{idb}/close"),
            Some(&ta),
            json!({"close": true}),
        )
        .await;
        call(
            &app,
            "PUT",
            &format!("/api/friends/{ida}/close"),
            Some(&tb),
            json!({"close": true}),
        )
        .await;
        let (st, _) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "offline host");
        let _ws = hub.register(&idb).await;
        let (_, r) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&ta),
            json!({"host_id": idb}),
        )
        .await;
        let sid = r["id"].as_str().unwrap();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/respond"),
            Some(&tb),
            json!({"accept": false}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn voice_presence_and_refresh() {
        let state = legacy_guild_state().await;
        let hub = state.hub.clone();
        let app = router(state.clone());
        let (ta, ida) = register(&app, "erin").await;
        let (tb, _) = register(&app, "frank").await;
        let (_, g) = call(&app, "POST", "/api/guilds", Some(&ta), json!({"name": "G"})).await;
        let gid = g["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": g["invite_code"]}),
        )
        .await;
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let voice = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "voice")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let mut watcher = hub.register(&ida).await;
        // joining a text channel as voice is ignored
        api::handle_client_msg(
            &state,
            &ida,
            1,
            &json!({"t":"voice.join","d":{"channel_id":text}}).to_string(),
        )
        .await;
        let (_, snap) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(snap.as_array().unwrap().len(), 0);

        api::handle_client_msg(
            &state,
            &ida,
            1,
            &json!({"t":"voice.join","d":{"channel_id":voice}}).to_string(),
        )
        .await;
        let evt: Value = serde_json::from_str(&watcher.recv().await.unwrap()).unwrap();
        assert_eq!(evt["t"], "voice.state");
        assert_eq!(evt["d"]["joined"], true);
        let (_, snap) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(snap[0]["username"], "erin");
        assert_eq!(snap[0]["sharing"], false);
        api::handle_client_msg(
            &state,
            &ida,
            1,
            &json!({
                "t": "voice.self_state", "d": {"sharing": true, "camera_on": true}
            })
            .to_string(),
        )
        .await;
        let evt: Value = serde_json::from_str(&watcher.recv().await.unwrap()).unwrap();
        assert_eq!(evt["d"]["sharing"], true);
        assert_eq!(evt["d"]["camera_on"], true);
        api::handle_client_msg(
            &state,
            &ida,
            1,
            &json!({
                "t": "voice.self_state", "d": {"self_muted": true}
            })
            .to_string(),
        )
        .await;
        let (_, snap) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(snap[0]["camera_on"], true);
        assert_eq!(snap[0]["sharing"], true);
        assert_eq!(snap[0]["self_muted"], true);

        // an older socket closing must not drop the newer connection's state
        api::handle_client_msg(&state, &ida, 0, &json!({"t":"voice.leave"}).to_string()).await;
        let (_, snap) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(snap.as_array().unwrap().len(), 1);
        api::handle_client_msg(&state, &ida, 1, &json!({"t":"voice.leave"}).to_string()).await;
        let (_, snap) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(snap.as_array().unwrap().len(), 0);

        // outsiders cannot read voice presence; refresh returns a working token
        let (tc, _) = register(&app, "gina").await;
        let (st, _) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&tc),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, r) = call(&app, "POST", "/api/auth/refresh", Some(&ta), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        let (st, me) = call(
            &app,
            "GET",
            "/api/me",
            Some(r["token"].as_str().unwrap()),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(me["username"], "erin");
    }

    #[tokio::test]
    async fn remote_end_and_revoke_evict_livekit_room() {
        use std::sync::{Arc, Mutex};

        let evicted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = evicted.clone();
        let lk_app = Router::new().route(
            "/twirp/livekit.RoomService/DeleteRoom",
            post(move |body: axum::body::Bytes| {
                let sink = sink.clone();
                async move {
                    // Twirp protobuf body contains the room name string; store raw UTF-8 lossily for assertion.
                    sink.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).into_owned());
                    (
                        StatusCode::OK,
                        [("content-type", "application/protobuf")],
                        Vec::<u8>::new(),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, lk_app).await;
        });

        let mut state = test_state().await;
        state.config.media.default.control_url = format!("http://{addr}");
        let hub = state.hub.clone();
        let app = router(state.clone());
        let (ta, ida) = register(&app, "hostuser").await;
        let (tb, idb) = register(&app, "ctrluser").await;
        let mut host_ws = hub.register(&ida).await;
        let mut ctrl_ws = hub.register(&idb).await;

        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "ctrluser"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{ida}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        call(
            &app,
            "PUT",
            &format!("/api/friends/{idb}/close"),
            Some(&ta),
            json!({"close": true}),
        )
        .await;
        call(
            &app,
            "PUT",
            &format!("/api/friends/{ida}/close"),
            Some(&tb),
            json!({"close": true}),
        )
        .await;

        // Session 1: ended explicitly via /api/remote/{id}/end -> notifies BOTH sides & deletes LiveKit room
        let (st, r1) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&tb),
            json!({"host_id": ida}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let sid1 = r1["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            &format!("/api/remote/{sid1}/respond"),
            Some(&ta),
            json!({"accept": true, "mode": "view"}),
        )
        .await;
        while host_ws.try_recv().is_ok() {}
        while ctrl_ws.try_recv().is_ok() {}
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid1}/end"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let e_host: Value = serde_json::from_str(&host_ws.recv().await.unwrap()).unwrap();
        let e_ctrl: Value = serde_json::from_str(&ctrl_ws.recv().await.unwrap()).unwrap();
        assert_eq!(e_host["t"], "remote.ended");
        assert_eq!(e_ctrl["t"], "remote.ended");
        assert!(
            evicted
                .lock()
                .unwrap()
                .iter()
                .any(|b| b.contains(&format!("remote-{sid1}")))
        );

        // Session 2: host drops offline -> end_sessions_for_user ends session & deletes LiveKit room
        let (_, r2) = call(
            &app,
            "POST",
            "/api/remote/request",
            Some(&tb),
            json!({"host_id": ida}),
        )
        .await;
        let sid2 = r2["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            &format!("/api/remote/{sid2}/respond"),
            Some(&ta),
            json!({"accept": true, "mode": "control"}),
        )
        .await;
        remote::end_sessions_for_user(&state, &ida).await.unwrap();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/remote/{sid2}/token"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert!(
            evicted
                .lock()
                .unwrap()
                .iter()
                .any(|b| b.contains(&format!("remote-{sid2}")))
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn auth_rate_limiter_blocks_burst() {
        let mut state = test_state().await;
        state.auth_limiter = auth::AuthRateLimiter::new(Duration::from_secs(60), 3);
        let app = router(state);
        for i in 0..3 {
            let (st, _) = call(
                &app,
                "POST",
                "/api/auth/login",
                None,
                json!({"username": format!("u{i}"), "password": "wrongpassword"}),
            )
            .await;
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        }
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "u3", "password": "wrongpassword"}),
        )
        .await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn guild_roles_moderation_and_message_lifecycle() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());
        let (to, ido) = register(&app, "owner1").await;
        let (ta, ida) = register(&app, "admin1").await;
        let (tm, idm) = register(&app, "member1").await;

        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&to),
            json!({"name": "OldName"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let code = g["invite_code"].as_str().unwrap().to_string();

        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&ta),
            json!({"code": code}),
        )
        .await;
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tm),
            json!({"code": code}),
        )
        .await;

        // member cannot create channels or rename guild
        let (st, _) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}"),
            Some(&tm),
            json!({"name": "Hack"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // owner promotes admin1 -> admin1 can rename guild, create/rename/delete channel
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/members/{ida}/role"),
            Some(&to),
            json!({"role": "admin"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, g2) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}"),
            Some(&ta),
            json!({"name": "NewName"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(g2["name"], "NewName");
        let (st, ch) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            json!({"name": "dev", "kind": "text"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let cid = ch["id"].as_str().unwrap().to_string();
        let (st, ch2) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}/channels/{cid}"),
            Some(&ta),
            json!({"name": "engineering"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ch2["name"], "engineering");

        // message edit (author only) & delete (admin can moderate others' messages)
        let (st, m) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&tm),
            json!({"content": "typo"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let mid = m["id"].as_str().unwrap().to_string();
        let (st, _) = call(
            &app,
            "PATCH",
            &format!("/api/channels/{cid}/messages/{mid}"),
            Some(&ta),
            json!({"content": "hijack"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, m2) = call(
            &app,
            "PATCH",
            &format!("/api/channels/{cid}/messages/{mid}"),
            Some(&tm),
            json!({"content": "fixed"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(m2["content"], "fixed");
        assert!(m2["edited_at"].is_i64());
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/channels/{cid}/messages/{mid}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // admin cannot kick owner, CAN ban regular member
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/members/{ido}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/members/{idm}?ban=true"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tm),
            json!({"code": code}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // admin can leave, owner cannot leave (must delete)
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/leave"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/leave"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let panel = admin_login(&app, "owner1").await;
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&panel),
                json!({"primary_guild_id":gid})
            )
            .await
            .0,
            StatusCode::OK
        );
        // Active Primary Hub cannot be deleted until another hub is selected (409 Conflict).
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/guilds/{gid}"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/admin/hub/guilds/{gid}"),
                Some(&panel),
                Value::Null
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let (_, replacement) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&to),
            json!({"name":"New hub"}),
        )
        .await;
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&panel),
                json!({"primary_guild_id":replacement["id"]})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/admin/hub/guilds/{gid}"),
                Some(&panel),
                json!({"name":"stale"})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/guilds/{gid}"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn friends_blocks_dms_and_password_change() {
        let state = test_state().await;
        let app = router(state.clone());
        let (ta, ida) = register(&app, "dm_alice").await;
        let (tb, idb) = register(&app, "dm_bob").await;

        let profile = format!("/api/users/{idb}/profile");
        let (st, card) = call(&app, "GET", &profile, Some(&ta), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            card,
            json!({"id": idb, "username": "dm_bob", "avatar_updated_at": null})
        );

        // cannot DM before being friends
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/dms/{idb}/messages"),
            Some(&ta),
            json!({"content": "hi"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // send & cancel outgoing friend request
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "dm_bob"}),
        )
        .await;
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/friends/{idb}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // become friends -> DM send, edit, list, delete
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "dm_bob"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{ida}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        let send = encrypted_fixture(&state, &ida, &e2ee::dm_group(&ida, &idb)).await;
        let edited = send(2);
        let (st, dm) = call(
            &app,
            "POST",
            &format!("/api/dms/{idb}/messages"),
            Some(&ta),
            send(1),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let dmid = dm["id"].as_str().unwrap().to_string();
        let (st, dm2) = call(
            &app,
            "PATCH",
            &format!("/api/dms/{idb}/messages/{dmid}"),
            Some(&ta),
            edited.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(dm2["content"], edited["content"]);
        let (st, hist) = call(
            &app,
            "GET",
            &format!("/api/dms/{ida}/messages"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hist[0]["content"], edited["content"]);
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/dms/{idb}/messages/{dmid}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // block removes friendship and blocks future friend requests & DMs
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/blocks/{idb}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(&app, "GET", &profile, Some(&ta), Value::Null).await.0,
            StatusCode::NOT_FOUND
        );
        let (st, _) = call(
            &app,
            "POST",
            "/api/friends",
            Some(&tb),
            json!({"username": "dm_alice"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/dms/{ida}/messages"),
            Some(&tb),
            json!({"content": "hey"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/blocks/{idb}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // change password -> old fails, new works
        let (st, _) = call(
            &app,
            "POST",
            "/api/me/password",
            Some(&ta),
            json!({"current_password": "wrong", "new_password": "newpassword123"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "POST",
            "/api/me/password",
            Some(&ta),
            json!({"current_password": "password123", "new_password": "newpassword123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "dm_alice", "password": "newpassword123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn password_recovery_rotates_codes_and_invalidates_sessions() {
        let state = test_state().await;
        let app = router(state.clone());
        let (token, id) = register(&app, "recover_me").await;
        let generate = |password: &str| {
            call(
                &app,
                "POST",
                "/api/me/recovery-code",
                Some(&token),
                json!({"current_password": password}),
            )
        };
        assert_eq!(generate("wrong").await.0, StatusCode::FORBIDDEN);
        let (_, first) = generate("password123").await;
        let (_, second) = generate("password123").await;
        let reset = |code: &Value| {
            call(
                &app,
                "POST",
                "/api/auth/reset-password",
                None,
                json!({"username": "recover_me", "code": code, "new_password": "updated_password"}),
            )
        };
        assert_eq!(reset(&first["code"]).await.0, StatusCode::BAD_REQUEST);
        sqlx::query("UPDATE users SET recovery_expires_at = 0 WHERE id = ?")
            .bind(&id)
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(reset(&second["code"]).await.0, StatusCode::BAD_REQUEST);
        let (_, third) = generate("password123").await;
        let mut rx = state.hub.register(&id).await;
        assert_eq!(reset(&third["code"]).await.0, StatusCode::OK);
        assert!(rx.recv().await.is_none());
        assert_eq!(reset(&third["code"]).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            call(&app, "POST", "/api/auth/refresh", Some(&token), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let login = |password: &str| {
            call(
                &app,
                "POST",
                "/api/auth/login",
                None,
                json!({"username": "recover_me", "password": password}),
            )
        };
        assert_eq!(login("password123").await.0, StatusCode::UNAUTHORIZED);
        let (status, data) = login("updated_password").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/auth/refresh",
                data["token"].as_str(),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn attachments_upload_access_control_and_sanitization() {
        let state = legacy_guild_state().await;
        let app = router(state);
        let (ta, _) = register(&app, "up_alice").await;
        let (tb, _) = register(&app, "up_bob").await;
        let (tc, _) = register(&app, "up_outsider").await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "Files"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": g["invite_code"]}),
        )
        .await;
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Upload an SVG (should be downgraded to application/octet-stream to prevent stored XSS)
        let boundary = "----tiscordtest";
        let multipart_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"scope\"\r\n\r\nchannel\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"scope_id\"\r\n\r\n{text}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"evil.svg\"\r\nContent-Type: image/svg+xml\r\n\r\n<svg onload=alert(1)/>\r\n\
             --{boundary}--\r\n"
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/uploads")
            .header("authorization", format!("Bearer {ta}"))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(multipart_body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let up: Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(up["mime"], "application/octet-stream");
        let aid = up["id"].as_str().unwrap().to_string();

        // Attach to message with empty caption
        let (st, msg) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&ta),
            json!({"attachment_id": aid}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(msg["attachment"]["filename"], "evil.svg");

        // Guild member can download with nosniff; outsider gets 403
        let req_ok = Request::builder()
            .method("GET")
            .uri(format!("/api/uploads/{aid}"))
            .header("authorization", format!("Bearer {tb}"))
            .body(Body::empty())
            .unwrap();
        let res_ok = app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(res_ok.status(), StatusCode::OK);
        assert_eq!(
            res_ok.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        let req_deny = Request::builder()
            .method("GET")
            .uri(format!("/api/uploads/{aid}"))
            .header("authorization", format!("Bearer {tc}"))
            .body(Body::empty())
            .unwrap();
        let res_deny = app.clone().oneshot(req_deny).await.unwrap();
        assert_eq!(res_deny.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn replies_reactions_search_and_user_profiles() {
        let state = legacy_guild_state().await;
        let app = router(state);
        let (ta, ida) = register(&app, "prof_alice").await;
        let (tb, _) = register(&app, "prof_bob").await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "Rich"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": g["invite_code"]}),
        )
        .await;
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Post original message & reply to it
        let (st, m1) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&ta),
            json!({"content": "100% Rust_test ready"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let m1_id = m1["id"].as_str().unwrap().to_string();
        let (st, m2) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&tb),
            json!({"content": "looks awesome", "reply_to_id": m1_id}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(m2["reply_to"]["id"], m1_id);
        assert_eq!(m2["reply_to"]["author"], "prof_alice");

        // Invalid reply_to_id is rejected
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&tb),
            json!({"content": "bad", "reply_to_id": "nonexistent"}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Reactions: alice & bob react with 👍, then alice toggles off
        let (st, r1) = call(
            &app,
            "PUT",
            &format!("/api/channels/{text}/messages/{m1_id}/reactions"),
            Some(&ta),
            json!({"emoji": "👍"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r1["added"], true);
        assert_eq!(r1["count"], 1);
        let (st, r2) = call(
            &app,
            "PUT",
            &format!("/api/channels/{text}/messages/{m1_id}/reactions"),
            Some(&tb),
            json!({"emoji": "👍"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r2["count"], 2);
        let (st, r3) = call(
            &app,
            "PUT",
            &format!("/api/channels/{text}/messages/{m1_id}/reactions"),
            Some(&ta),
            json!({"emoji": "👍"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r3["added"], false);
        assert_eq!(r3["count"], 1);

        // Search respects literal % and _ without wildcard blowup
        let (st, found) = call(
            &app,
            "GET",
            &format!("/api/channels/{text}/messages?q=100%25%20Rust_test"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(found.as_array().unwrap().len(), 1);
        assert_eq!(found[0]["id"], m1_id);
        assert_eq!(found[0]["reactions"][0]["emoji"], "👍");
        assert_eq!(found[0]["reactions"][0]["count"], 1);
        assert_eq!(found[0]["reactions"][0]["me"], false);

        // Profile custom status
        let (st, prof) = call(
            &app,
            "PATCH",
            "/api/me",
            Some(&ta),
            json!({"status_text": "Playing GTA Online"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(prof["status_text"], "Playing GTA Online");

        let (_, updated) = call(
            &app,
            "PATCH",
            "/api/me",
            Some(&ta),
            json!({"bio": "About me"}),
        )
        .await;
        assert_eq!(updated["status_text"], "Playing GTA Online");
        let (_, cleared) = call(
            &app,
            "PATCH",
            "/api/me",
            Some(&ta),
            json!({"status_text": ""}),
        )
        .await;
        assert_eq!(cleared["bio"], "About me");
        assert!(cleared["status_text"].is_null());
        call(
            &app,
            "PATCH",
            "/api/me",
            Some(&ta),
            json!({"status_text": "Playing GTA Online"}),
        )
        .await;

        // Avatar upload rejects fake SVG and accepts real PNG header
        let boundary = "----avtest";
        let bad_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.svg\"\r\nContent-Type: image/png\r\n\r\n<svg/>\r\n--{boundary}--\r\n"
        );
        let req_bad = Request::builder()
            .method("POST")
            .uri("/api/me/avatar")
            .header("authorization", format!("Bearer {ta}"))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(bad_body))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req_bad).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        let mut png_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .into_bytes();
        png_body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0]);
        png_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let req_ok = Request::builder()
            .method("POST")
            .uri("/api/me/avatar")
            .header("authorization", format!("Bearer {ta}"))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(png_body))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req_ok).await.unwrap().status(),
            StatusCode::OK
        );

        let req_get = Request::builder()
            .method("GET")
            .uri(format!("/api/users/{ida}/avatar"))
            .body(Body::empty())
            .unwrap();
        let res_get = app.clone().oneshot(req_get).await.unwrap();
        assert_eq!(res_get.status(), StatusCode::OK);
        assert_eq!(res_get.headers().get("content-type").unwrap(), "image/png");

        let (st, _) = call(&app, "DELETE", "/api/me/avatar", Some(&ta), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        let req_gone = Request::builder()
            .method("GET")
            .uri(format!("/api/users/{ida}/avatar"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req_gone).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn private_channels_and_member_overrides() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());
        let (owner, _) = register(&app, "private_owner").await;
        let (alice, aid) = register(&app, "private_alice").await;
        let (bob, bid) = register(&app, "private_bob").await;
        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner),
            json!({"name":"Access"}),
        )
        .await;
        let guild = g["id"].as_str().unwrap();
        let base = format!("/api/guilds/{guild}");
        let create = format!("{base}/private-channels");
        let join = json!({"code":g["invite_code"]});
        for token in [&alice, &bob] {
            call(&app, "POST", "/api/guilds/join", Some(token), join.clone()).await;
        }
        let (_, role) = call(
            &app,
            "POST",
            &format!("{base}/roles"),
            Some(&owner),
            json!({"name":"Team", "color":"#5865f2", "permissions":0}),
        )
        .await;
        let team = role["id"].as_str().unwrap();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("{base}/members/{aid}/roles"),
                Some(&owner),
                json!({"role_ids":[team]})
            )
            .await
            .0,
            StatusCode::OK
        );
        let invalid = json!({"name":"rollback","kind":"voice","user_ids":[aid,"not-a-member"]});
        assert_eq!(
            call(&app, "POST", &create, Some(&owner), invalid).await.0,
            StatusCode::BAD_REQUEST
        );
        let (_, list) = call(
            &app,
            "GET",
            &format!("{base}/channels"),
            Some(&owner),
            Value::Null,
        )
        .await;
        assert!(
            !list
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "rollback")
        );
        let mut ws = state.hub.register(&bid).await;
        let req = json!({"name":"private","kind":"text","role_ids":[team]});
        assert_eq!(
            call(&app, "POST", &create, Some(&alice), req.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (status, channel) = call(&app, "POST", &create, Some(&owner), req).await;
        assert_eq!(status, StatusCode::OK);
        let id = channel["id"].as_str().unwrap();
        assert_eq!(channel["is_private"], true);
        assert!(
            ws.try_recv().is_err(),
            "creation must not be announced to outsiders"
        );
        let messages = format!("/api/channels/{id}/messages");
        let target = |uid: &str| format!("{base}/channels/{id}/member-overrides/{uid}");
        let send = json!({"content":"test"});
        assert_eq!(
            call(&app, "POST", &messages, Some(&alice), send.clone())
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "POST", &messages, Some(&bob), send.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let view = roles::PERM_VIEW_CHANNEL;
        let read_only = json!({"allow_perms":view, "deny_perms":roles::PERM_SEND_MESSAGES});
        assert_eq!(
            call(&app, "PUT", &target(&bid), Some(&bob), read_only.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "PUT", &target(&bid), Some(&owner), read_only)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", &messages, Some(&bob), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "POST", &messages, Some(&bob), send).await.0,
            StatusCode::FORBIDDEN
        );
        let hide = json!({"allow_perms":0,"deny_perms":view});
        assert_eq!(
            call(&app, "PUT", &target(&aid), Some(&owner), hide).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", &messages, Some(&alice), Value::Null)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "DELETE", &target(&aid), Some(&owner), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", &messages, Some(&alice), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        let (_, vc) = call(
            &app,
            "POST",
            &create,
            Some(&owner),
            json!({"name":"private-call","kind":"voice","user_ids":[bid]}),
        )
        .await;
        let vc_id = vc["id"].as_str().unwrap();
        let token = format!("/api/channels/{vc_id}/voice-token");
        assert_eq!(
            call(&app, "POST", &token, Some(&alice), Value::Null)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "POST", &token, Some(&bob), Value::Null).await.0,
            StatusCode::OK
        );
        api::handle_client_msg(
            &state,
            &bid,
            1,
            &json!({"t":"voice.join","d":{"channel_id":vc_id}}).to_string(),
        )
        .await;
        let preview = format!("/api/channels/{vc_id}/voice-preview?guild={guild}");
        assert_eq!(
            call(&app, "GET", &preview, Some(&alice), Value::Null)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let invite_card = format!(
            "/api/channels/{vc_id}/voice-preview?invite={}",
            g["invite_code"].as_str().unwrap()
        );
        assert_eq!(
            call(&app, "GET", &invite_card, Some(&bob), Value::Null)
                .await
                .1["name"],
            "private-call"
        );
        let (status, card) = call(&app, "GET", &preview, Some(&bob), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            card["participants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|name| name == "private_bob")
        );
        assert_eq!(card["members"][0]["user_id"], bid);
        assert!(card["members"][0].get("socket").is_none());
        assert_eq!(card["user_limit"], 0);
        let voice_access = format!("{base}/channels/{vc_id}/member-overrides/{bid}");
        let no_join = json!({"allow_perms":view, "deny_perms":roles::PERM_VOICE_CONNECT});
        assert_eq!(
            call(&app, "PUT", &voice_access, Some(&owner), no_join)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "POST", &token, Some(&bob), Value::Null).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "GET", &preview, Some(&bob), Value::Null).await.0,
            StatusCode::FORBIDDEN
        );
        call(
            &app,
            "POST",
            &format!("{base}/leave"),
            Some(&bob),
            Value::Null,
        )
        .await;
        call(&app, "POST", "/api/guilds/join", Some(&bob), join).await;
        assert_eq!(
            call(&app, "GET", &messages, Some(&bob), Value::Null)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn hidden_roster_is_enforced_for_members_and_online_previews() {
        let state = test_state().await;
        let app = router(state.clone());
        let (owner, owner_id) = register(&app, "roster_owner").await;
        let (member, member_id) = register(&app, "roster_member").await;
        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner),
            json!({"name":"Private"}),
        )
        .await;
        assert_eq!(g["hide_members"], false);
        let id = g["id"].as_str().unwrap();
        let path = format!("/api/guilds/{id}");
        let roster = format!("{path}/members");
        let preview = format!("{path}/online");
        let _ws = state.hub.register(&owner_id).await;
        let visibility = format!("{roster}/{owner_id}/visibility");
        assert_eq!(
            call(&app, "GET", &roster, Some(&member), Value::Null)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&member),
            json!({"code":g["invite_code"]}),
        )
        .await;
        assert_eq!(
            call(&app, "GET", &roster, Some(&member), Value::Null)
                .await
                .1
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let hide = json!({"hidden":true});
        assert_eq!(
            call(&app, "PUT", &visibility, Some(&member), hide.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "PUT", &visibility, Some(&owner), hide).await.0,
            StatusCode::OK
        );
        let visible = call(&app, "GET", &roster, Some(&member), Value::Null)
            .await
            .1;
        assert_eq!(visible.as_array().unwrap().len(), 1);
        assert_eq!(visible[0]["id"], member_id);
        let sample = call(&app, "GET", &preview, Some(&member), Value::Null)
            .await
            .1;
        assert_eq!(sample["members"], json!([]));
        assert_eq!(
            call(&app, "GET", &roster, Some(&owner), Value::Null)
                .await
                .1[0]["hidden"],
            true
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &visibility,
                Some(&owner),
                json!({"hidden":false})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, updated) = call(
            &app,
            "PATCH",
            &path,
            Some(&owner),
            json!({"hide_members":true}),
        )
        .await;
        assert_eq!(updated["hide_members"], true);
        let disable = json!({"hide_members":false});
        assert_eq!(
            call(&app, "PATCH", &path, Some(&member), disable.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (_, renamed) = call(
            &app,
            "PATCH",
            &path,
            Some(&owner),
            json!({"name":"Renamed"}),
        )
        .await;
        assert_eq!(renamed["hide_members"], true);
        let (_, visible) = call(&app, "GET", &roster, Some(&member), Value::Null).await;
        assert_eq!(visible.as_array().unwrap().len(), 1);
        assert_eq!(visible[0]["id"], member_id);
        assert!(visible[0]["permissions"].is_number());
        let (_, counts) = call(&app, "GET", &preview, Some(&member), Value::Null).await;
        assert_eq!(counts, json!({"total":2, "online":1, "members":[]}));
        assert_eq!(
            call(&app, "GET", &preview, Some(&owner), Value::Null)
                .await
                .1["members"][0]["id"],
            owner_id
        );
        assert_eq!(
            call(&app, "GET", &roster, Some(&owner), Value::Null)
                .await
                .1
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let role = format!("{roster}/{member_id}/role");
        for (name, count) in [("admin", 2), ("member", 1)] {
            assert_eq!(
                call(&app, "PUT", &role, Some(&owner), json!({"role":name}))
                    .await
                    .0,
                StatusCode::OK
            );
            assert_eq!(
                call(&app, "GET", &roster, Some(&member), Value::Null)
                    .await
                    .1
                    .as_array()
                    .unwrap()
                    .len(),
                count
            );
        }
        call(&app, "PATCH", &path, Some(&owner), disable).await;
        assert_eq!(
            call(&app, "GET", &roster, Some(&member), Value::Null)
                .await
                .1
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn friend_voice_and_online_summary_respect_visibility() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());
        let (ta, a) = register(&app, "voice_alice").await;
        let (tb, _) = register(&app, "voice_bob").await;
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "voice_bob"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{a}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name":"Squad"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap();
        let (_, channels) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let room = channels
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "voice")
            .unwrap();
        let _ws = state.hub.register(&a).await;
        api::handle_client_msg(
            &state,
            &a,
            1,
            &json!({"t":"voice.join","d":{"channel_id":room["id"]}}).to_string(),
        )
        .await;
        let summary = format!("/api/guilds/{gid}/online");
        assert_eq!(
            call(&app, "GET", &summary, Some(&tb), Value::Null).await.0,
            StatusCode::FORBIDDEN
        );
        let (_, friends) = call(&app, "GET", "/api/friends", Some(&tb), Value::Null).await;
        assert!(friends["friends"][0]["voice"].is_null());
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code":g["invite_code"]}),
        )
        .await;
        let (_, friends) = call(&app, "GET", "/api/friends", Some(&tb), Value::Null).await;
        assert_eq!(friends["friends"][0]["voice"]["channel_id"], room["id"]);
        let (_, online) = call(&app, "GET", &summary, Some(&tb), Value::Null).await;
        assert_eq!(online["online"], 1);
        assert_eq!(online["members"][0]["id"], a);
        let (_, roles) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/roles"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let everyone = roles
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["is_default"] == true)
            .unwrap();
        let path = format!(
            "/api/guilds/{gid}/channels/{}/overrides/{}",
            room["id"].as_str().unwrap(),
            everyone["id"].as_str().unwrap()
        );
        let deny = json!({"allow_perms": 0, "deny_perms": roles::PERM_VIEW_CHANNEL});
        assert_eq!(
            call(&app, "PUT", &path, Some(&ta), deny).await.0,
            StatusCode::OK
        );
        assert!(
            call(&app, "GET", "/api/friends", Some(&tb), Value::Null)
                .await
                .1["friends"][0]["voice"]
                .is_null()
        );
        assert_eq!(
            call(&app, "DELETE", &path, Some(&ta), Value::Null).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", "/api/friends", Some(&tb), Value::Null)
                .await
                .1["friends"][0]["voice"]["guild_name"],
            "Squad"
        );
        sqlx::query("UPDATE users SET presence_status='invisible' WHERE id=?")
            .bind(&a)
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(
            call(&app, "GET", &summary, Some(&tb), Value::Null).await.1["online"],
            0
        );
        assert!(
            call(&app, "GET", "/api/friends", Some(&tb), Value::Null)
                .await
                .1["friends"][0]["voice"]
                .is_null()
        );
    }

    #[tokio::test]
    async fn games_catalog_activity_and_dm_calls() {
        let state = test_state().await;
        let hub = state.hub.clone();
        let app = router(state.clone());
        let (ta, ida) = register(&app, "gamer_a").await;
        let (tb, idb) = register(&app, "gamer_b").await;

        // Server-stored games catalog & SVG logo
        let (st, list) = call(&app, "GET", "/api/games", Some(&ta), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        let arr = list.as_array().unwrap();
        assert!(arr.len() >= 25);
        assert!(
            arr.iter()
                .any(|g| g["id"] == "cs2" && g["name"] == "Counter-Strike 2")
        );
        let req_ico = Request::builder()
            .method("GET")
            .uri("/api/games/cs2/icon")
            .body(Body::empty())
            .unwrap();
        let res_ico = app.clone().oneshot(req_ico).await.unwrap();
        assert_eq!(res_ico.status(), StatusCode::OK);
        assert_eq!(
            res_ico.headers().get("content-type").unwrap(),
            "image/svg+xml; charset=utf-8"
        );

        // Become friends & come online
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "gamer_b"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{ida}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        let _wsa = hub.register(&ida).await;
        let mut wsb = hub.register(&idb).await;

        // Game activity broadcast via WebSocket
        api::handle_client_msg(
            &state,
            &ida,
            1,
            &json!({"t": "activity.update", "d": {"game_id": "valorant", "detail": "In lobby"}})
                .to_string(),
        )
        .await;
        let evt: Value = serde_json::from_str(&wsb.recv().await.unwrap()).unwrap();
        assert_eq!(evt["t"], "activity.update");
        assert_eq!(evt["d"]["activity"]["game_id"], "valorant");
        assert_eq!(evt["d"]["activity"]["name"], "VALORANT");
        assert_eq!(evt["d"]["activity"]["detail"], "In lobby");
        let (_, friends) = call(&app, "GET", "/api/friends", Some(&tb), Value::Null).await;
        assert_eq!(friends["friends"][0]["activity"]["game_id"], "valorant");
        assert_eq!(friends["friends"][0]["activity"]["detail"], "In lobby");
        for detail in [json!("In a match"), json!(null), json!("private.ts")] {
            api::handle_client_msg(
                &state,
                &ida,
                1,
                &json!({"t":"activity.update","d":{"game_id":"valorant","detail":detail}})
                    .to_string(),
            )
            .await;
            let update: Value = serde_json::from_str(&wsb.recv().await.unwrap()).unwrap();
            let act = &update["d"]["activity"];
            assert_eq!(act["started_at"], evt["d"]["activity"]["started_at"]);
            if detail == "In a match" {
                assert_eq!(act["detail"], detail);
            } else {
                assert!(act.get("detail").is_none());
            }
        }

        // 1-on-1 DM Call lifecycle: start -> token blocked while ringing -> accept -> token works -> end
        let (st, c) = call(
            &app,
            "POST",
            "/api/calls",
            Some(&ta),
            json!({"peer_id": idb, "video": true}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c}");
        let cid = c["id"].as_str().unwrap().to_string();
        let incoming: Value = serde_json::from_str(&wsb.recv().await.unwrap()).unwrap();
        assert_eq!(incoming["t"], "call.incoming");
        assert_eq!(incoming["d"]["id"], cid);
        assert_eq!(incoming["d"]["video"], true);

        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/calls/{cid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/calls/{cid}/respond"),
            Some(&ta),
            json!({"accept": true}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/calls/{cid}/respond"),
            Some(&tb),
            json!({"accept": true}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, tok) = call(
            &app,
            "POST",
            &format!("/api/calls/{cid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(tok["token"].as_str().unwrap().split('.').count() == 3);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/calls/{cid}/end"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/calls/{cid}/token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn custom_roles_permissions_and_voice_moderation() {
        let state = legacy_guild_state().await;
        let hub = state.hub.clone();
        let app = router(state.clone());
        let (to, ido) = register(&app, "rb_owner").await;
        let (tm, idm) = register(&app, "rb_mod").await;
        let (tu, idu) = register(&app, "rb_user").await;

        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&to),
            json!({"name": "RBAC Guild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let code = g["invite_code"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tm),
            json!({"code": code}),
        )
        .await;
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tu),
            json!({"code": code}),
        )
        .await;

        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&to),
            Value::Null,
        )
        .await;
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let voice1 = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "voice")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (_, v2) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/channels"),
            Some(&to),
            json!({"name": "AFK", "kind": "voice"}),
        )
        .await;
        let voice2 = v2["id"].as_str().unwrap().to_string();

        // Default roles seeded (@everyone + Moderator)
        let (st, rlist) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/roles"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let roles_arr = rlist.as_array().unwrap();
        let everyone = roles_arr.iter().find(|r| r["is_default"] == true).unwrap();
        let everyone_id = everyone["id"].as_str().unwrap().to_string();
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/guilds/{gid}/roles/{everyone_id}"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // Create custom "Voice Mod" role with VOICE_MUTE_MEMBERS | VOICE_DEAFEN_MEMBERS | VOICE_MOVE_MEMBERS
        let vm_perms = roles::PERM_VOICE_MUTE_MEMBERS
            | roles::PERM_VOICE_DEAFEN_MEMBERS
            | roles::PERM_VOICE_MOVE_MEMBERS;
        let (st, custom_role) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/roles"),
            Some(&to),
            json!({"name": "Voice Mod", "color": "#f0b232", "permissions": vm_perms}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{custom_role}");
        let vmid = custom_role["id"].as_str().unwrap().to_string();

        // Assign Voice Mod to rb_mod -> can server-mute/deafen/move rb_user, cannot create channels or moderate owner
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/members/{idm}/roles"),
            Some(&to),
            json!({"role_ids": [vmid]}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{gid}/channels"),
                Some(&tm),
                json!({"name": "nope", "kind": "text"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{gid}/voice/{ido}"),
                Some(&tm),
                json!({"server_muted": true})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // rb_user joins voice, then rb_mod server-mutes, server-deafens, moves, and disconnects rb_user
        let mut wsu = hub.register(&idu).await;
        api::handle_client_msg(
            &state,
            &idu,
            1,
            &json!({"t": "voice.join", "d": {"channel_id": voice1}}).to_string(),
        )
        .await;
        while wsu.try_recv().is_ok() {}

        let (st, res) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/voice/{idu}"),
            Some(&tm),
            json!({"server_muted": true, "server_deafened": true}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{res}");
        assert_eq!(res["server_muted"], true);
        assert_eq!(res["server_deafened"], true);

        let (_, tok) = call(
            &app,
            "POST",
            &format!("/api/channels/{voice1}/voice-token"),
            Some(&tu),
            Value::Null,
        )
        .await;
        assert_eq!(tok["server_muted"], true);
        assert_eq!(tok["server_deafened"], true);

        // Move to AFK voice channel
        let (st, moved) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/voice/{idu}"),
            Some(&tm),
            json!({"move_channel_id": voice2}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{moved}");
        assert_eq!(moved["moved_to"], voice2);

        // Disconnect from voice
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/voice/{idu}"),
            Some(&tm),
            json!({"disconnect": true}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (_, snap) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/voice"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(snap.as_array().unwrap().len(), 0);

        // Strip SEND_MESSAGES from @everyone -> rb_user can still READ channel, cannot SEND message
        let (st, _) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}/roles/{everyone_id}"),
            Some(&to),
            json!({"permissions": roles::PERM_VOICE_CONNECT | roles::PERM_VIEW_CHANNEL}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{text}/messages"),
                Some(&tu),
                json!({"content": "blocked"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("/api/channels/{text}/messages"),
                Some(&tu),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn community_suite_features_end_to_end() {
        let state = legacy_guild_state().await;
        let hub = state.hub.clone();
        let app = router(state.clone());
        let (to, ido) = register(&app, "suite_owner").await;
        let (tu, idu) = register(&app, "suite_member").await;
        let (tb, idb) = register(&app, "suite_banned").await;

        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&to),
            json!({"name": "ProGuild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();

        // 1. Managed invite link with max_uses=1 -> suite_member joins, suite_banned fails max_uses
        let (st, inv) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/invites"),
            Some(&to),
            json!({"max_uses": 1, "expires_in_secs": 3600}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{inv}");
        let mcode = inv["code"].as_str().unwrap().to_string();
        let preview = format!("/api/guilds/invite-preview?code={mcode}");
        let (st, card) = call(&app, "GET", &preview, Some(&tu), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(card, json!({"name": "ProGuild", "members": 1}));
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&tu),
                json!({"code": mcode})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&tb),
                json!({"code": mcode})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        assert_eq!(
            call(&app, "GET", &preview, Some(&tb), Value::Null).await.0,
            StatusCode::BAD_REQUEST
        );

        // Ban + List Bans + Unban flow
        let base_code = g["invite_code"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": base_code}),
        )
        .await;
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/guilds/{gid}/members/{idb}?ban=true"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, bans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/bans"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(bans.as_array().unwrap().len(), 1);
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/guilds/{gid}/bans/{idb}"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );

        // 2. Categories + per-channel overrides (private VIP channel hidden from @everyone)
        let (st, cat) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/categories"),
            Some(&to),
            json!({"name": "Staff Only"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cat}");
        let cat_id = cat["id"].as_str().unwrap().to_string();
        let (st, secret_ch) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/channels"),
            Some(&to),
            json!({"name": "secret", "kind": "text", "category_id": cat_id}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{secret_ch}");
        let secret_id = secret_ch["id"].as_str().unwrap().to_string();

        let (_, roles_val) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/roles"),
            Some(&to),
            Value::Null,
        )
        .await;
        let everyone_id = roles_val
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["is_default"] == true)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/channels/{secret_id}/overrides/{everyone_id}"),
            Some(&to),
            json!({"allow_perms": 0, "deny_perms": roles::PERM_VIEW_CHANNEL}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // suite_member cannot see or read #secret
        let (_, mem_chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&tu),
            Value::Null,
        )
        .await;
        assert!(
            !mem_chans
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == secret_id)
        );
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("/api/channels/{secret_id}/messages"),
                Some(&tu),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 3. Voice channel settings: password, user_limit, bitrate + AFK channel
        let (st, vch) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/channels"),
            Some(&to),
            json!({"name": "VIP Voice", "kind": "voice", "user_limit": 1, "bitrate": 128000, "password": "secret42"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{vch}");
        let vid = vch["id"].as_str().unwrap().to_string();
        assert_eq!(vch["has_password"], true);
        assert_eq!(vch["bitrate"], 128000);
        assert_eq!(vch["user_limit"], 1);
        // Wrong/missing password rejected for non-admin; correct password succeeds
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{vid}/voice-token"),
                Some(&tu),
                json!({"password": "wrong"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, tok) = call(
            &app,
            "POST",
            &format!("/api/channels/{vid}/voice-token"),
            Some(&tu),
            json!({"password": "secret42"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{tok}");
        assert_eq!(tok["bitrate"], 128000);

        // Guild AFK setting
        let (st, gupd) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}"),
            Some(&to),
            json!({"afk_channel_id": vid, "afk_timeout_secs": 120}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{gupd}");
        assert_eq!(gupd["afk_channel_id"], vid);
        assert_eq!(gupd["afk_timeout_secs"], 120);

        // 4. Member Timeout blocks messaging
        let general = mem_chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/members/{idu}/timeout"),
            Some(&to),
            json!({"duration_secs": 300}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "muted!"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Clear timeout -> messaging works again
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid}/members/{idu}/timeout"),
                Some(&to),
                json!({"duration_secs": 0})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, m) = call(
            &app,
            "POST",
            &format!("/api/channels/{general}/messages"),
            Some(&tu),
            json!({"content": "hello world"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{m}");
        let mid = m["id"].as_str().unwrap().to_string();

        // 5. Pinned messages & Threads
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/channels/{general}/pins/{mid}"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, pins) = call(
            &app,
            "GET",
            &format!("/api/channels/{general}/pins"),
            Some(&tu),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pins.as_array().unwrap().len(), 1);

        let (st, thread) = call(
            &app,
            "POST",
            &format!("/api/channels/{general}/messages/{mid}/thread"),
            Some(&tu),
            json!({"name": "Discussion"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{thread}");
        let tid = thread["id"].as_str().unwrap().to_string();
        let (st, tmsg) = call(
            &app,
            "POST",
            &format!("/api/threads/{tid}/messages"),
            Some(&to),
            json!({"content": "Inside thread!"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{tmsg}");
        let (_, tlist) = call(
            &app,
            "GET",
            &format!("/api/threads/{tid}/messages"),
            Some(&tu),
            Value::Null,
        )
        .await;
        assert_eq!(tlist.as_array().unwrap().len(), 1);

        let nick_path = format!("/api/guilds/{gid}/members/{idu}/nickname");
        let (st, _) = call(
            &app,
            "PUT",
            &nick_path,
            Some(&tu),
            json!({"nickname": "Test"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            &app,
            "PUT",
            &nick_path,
            Some(&to),
            json!({"nickname": "Test"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 6. Presence status (DND / Invisible)
        let (st, me_upd) = call(
            &app,
            "PATCH",
            "/api/me",
            Some(&tu),
            json!({"presence_status": "invisible"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{me_upd}");
        assert_eq!(me_upd["presence_status"], "invisible");
        let mut wsu = hub.register(&idu).await;
        hub.set_presence_pref(&idu, "invisible").await;
        hub.set_activity(
            &idu,
            crate::hub::GameActivity {
                game_id: "private".into(),
                name: "Private Game".into(),
                detail: None,
                started_at: 1,
                socket: 0,
            },
        )
        .await;
        let (_, mems) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/members"),
            Some(&to),
            Value::Null,
        )
        .await;
        let mem_u = mems
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == idu)
            .unwrap();
        assert_eq!(mem_u["online"], false);
        assert_eq!(mem_u["presence_status"], "offline");
        assert!(mem_u["activity"].is_null());
        assert_eq!(mem_u["nickname"], "Test");
        let mut owner_events = hub.register(&ido).await;
        let activity = hub.get_activity(&idu).await;
        crate::games::broadcast_activity(&state, &idu, activity.as_ref()).await;
        assert!(
            owner_events.try_recv().is_err(),
            "invisible activity leaked to guild"
        );
        hub.set_presence_pref(&idu, "online").await;
        crate::games::broadcast_activity(&state, &idu, activity.as_ref()).await;
        assert!(owner_events.try_recv().unwrap().contains("Private Game"));
        hub.set_presence_pref(&idu, "invisible").await;
        drop(owner_events);

        // 7. TeamSpeak Poke & Soundboard & Whisper Lists
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/poke/{idu}"),
            Some(&to),
            json!({"message": "Jump in!", "guild_id": gid}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let mut saw_poke = false;
        while let Ok(raw) = wsu.try_recv() {
            if raw.contains("\"user.poke\"") && raw.contains("Jump in!") {
                saw_poke = true;
            }
        }
        assert!(saw_poke, "expected user.poke event");

        // Join voice and play built-in soundboard clip + start/stop whisper
        api::handle_client_msg(
            &state,
            &idu,
            2,
            &json!({"t": "voice.join", "d": {"channel_id": vid}}).to_string(),
        )
        .await;
        let (st, sounds) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/soundboard"),
            Some(&tu),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(sounds.as_array().unwrap().len() >= 6);
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/soundboard/play"),
            Some(&tu),
            json!({"sound_id": "builtin:airhorn"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, wh) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/voice/whisper/start"),
            Some(&to),
            json!({"target_channel_ids": [vid]}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{wh}");
        assert_eq!(wh["recipient_count"], 1);
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{gid}/voice/whisper/stop"),
                Some(&to),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );

        // 8. Audit Log captured our server actions
        let (st, logs) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/audit-logs"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(logs.as_array().unwrap().len() >= 5);
    }

    #[tokio::test]
    async fn server_pro_suite_end_to_end() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());
        let (to, _ido) = register(&app, "pro_owner").await;
        let (tu, idu) = register(&app, "pro_member").await;

        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&to),
            json!({"name": "AlphaHQ"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let invite = g["invite_code"].as_str().unwrap().to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&tu),
                json!({"code": invite})
            )
            .await
            .0,
            StatusCode::OK
        );

        // 1. Server description + User bio
        let (st, gupd) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}"),
            Some(&to),
            json!({"description": "Competitive gaming hub"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{gupd}");
        assert_eq!(gupd["description"], "Competitive gaming hub");

        let (st, me_upd) = call(
            &app,
            "PATCH",
            "/api/me",
            Some(&tu),
            json!({"bio": "FPS player & Rust fan"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{me_upd}");
        assert_eq!(me_upd["bio"], "FPS player & Rust fan");

        // 2. Role Hoist & Role Icon
        let (st, role) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/roles"),
            Some(&to),
            json!({"name": "VIP", "color": "#f1c40f", "permissions": 0, "hoist": true, "icon": "👑"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{role}");
        assert_eq!(role["hoist"], true);
        assert_eq!(role["icon"], "👑");
        let rid = role["id"].as_str().unwrap().to_string();

        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid}/members/{idu}/roles"),
                Some(&to),
                json!({"role_ids": [rid]})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, mems) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/members"),
            Some(&to),
            Value::Null,
        )
        .await;
        let mem_u = mems
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == idu)
            .unwrap();
        assert_eq!(mem_u["bio"], "FPS player & Rust fan");
        assert!(mem_u["joined_at"].as_i64().unwrap() > 0);
        assert_eq!(mem_u["roles"][0]["hoist"], true);
        assert_eq!(mem_u["roles"][0]["icon"], "👑");

        // 3. Channel Slowmode (enforcement for normal member, bypass for owner)
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&to),
            Value::Null,
        )
        .await;
        let general = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, ch_upd) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}/channels/{general}"),
            Some(&to),
            json!({"slowmode_secs": 30}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ch_upd}");
        assert_eq!(ch_upd["slowmode_secs"], 30);

        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "first"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "too fast"})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        // Owner bypasses slowmode
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&to),
                json!({"content": "mod 1"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&to),
                json!({"content": "mod 2"})
            )
            .await
            .0,
            StatusCode::OK
        );
        // Disable slowmode before AutoMod test
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/guilds/{gid}/channels/{general}"),
                Some(&to),
                json!({"slowmode_secs": 0})
            )
            .await
            .0,
            StatusCode::OK
        );

        // 4. AutoMod (word filter, link blocker, max mentions, and timeout action)
        let (st, am) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/automod"),
            Some(&to),
            json!({
                "enabled": true,
                "blocked_words": ["scamcoin"],
                "block_links": true,
                "max_mentions": 2,
                "action": "block",
                "timeout_secs": 120
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{am}");
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "buy ScamCoin now"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "visit evil.com now"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "@aaa @bbb @ccc hi"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Clean message allowed; owner bypasses word filter
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "hello friends"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&to),
                json!({"content": "owner scamcoin ok"})
            )
            .await
            .0,
            StatusCode::OK
        );

        // Switch AutoMod action to timeout -> triggers automatic timeout
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid}/automod"),
                Some(&to),
                json!({"enabled": true, "blocked_words": ["spam"], "block_links": false, "max_mentions": 0, "action": "timeout", "timeout_secs": 120}),
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "spam alert"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Now even clean message is blocked due to active timeout
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&tu),
                json!({"content": "clean msg"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 5. Ban with reason & delete_message_secs cleanup
        let (st, ban_res) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/members/{idu}?ban=true&reason=Spamming+chat&delete_message_secs=3600"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ban_res}");
        assert_eq!(ban_res["deleted_messages"], 2); // "first" and "hello friends"
        let (st, bans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/bans"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(bans[0]["reason"], "Spamming chat");
        assert_eq!(bans[0]["banned_by_name"], "pro_owner");

        // 6. Server Templates (create, preview, apply -> clones category, channel with slowmode, and hoisted role)
        let (_, cat) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/categories"),
            Some(&to),
            json!({"name": "Esports"}),
        )
        .await;
        let cat_id = cat["id"].as_str().unwrap().to_string();
        let _ = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/channels"),
            Some(&to),
            json!({"name": "scrims", "kind": "text", "category_id": cat_id, "slowmode_secs": 15}),
        )
        .await;

        let (st, tpl) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/templates"),
            Some(&to),
            json!({"name": "Gaming Squad", "description": "Ready-to-play layout"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{tpl}");
        let code = tpl["code"].as_str().unwrap().to_string();
        assert_eq!(tpl["summary"]["categories"], 1);
        assert!(tpl["summary"]["channels"].as_i64().unwrap() >= 3);

        let (st, prev) = call(
            &app,
            "GET",
            &format!("/api/templates/{code}"),
            Some(&tu),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{prev}");
        assert_eq!(prev["name"], "Gaming Squad");

        let (st, cloned) = call(
            &app,
            "POST",
            &format!("/api/templates/{code}/apply"),
            Some(&to),
            json!({"name": "ClonedHQ"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cloned}");
        let cid = cloned["id"].as_str().unwrap().to_string();
        let (_, cloned_cats) = call(
            &app,
            "GET",
            &format!("/api/guilds/{cid}/categories"),
            Some(&to),
            Value::Null,
        )
        .await;
        assert_eq!(cloned_cats[0]["name"], "Esports");
        let (_, cloned_chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{cid}/channels"),
            Some(&to),
            Value::Null,
        )
        .await;
        let scrim = cloned_chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "scrims")
            .unwrap();
        assert_eq!(scrim["slowmode_secs"], 15);
        let (_, cloned_roles) = call(
            &app,
            "GET",
            &format!("/api/guilds/{cid}/roles"),
            Some(&to),
            Value::Null,
        )
        .await;
        let vip = cloned_roles
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "VIP")
            .unwrap();
        assert_eq!(vip["hoist"], true);
        assert_eq!(vip["icon"], "👑");
    }

    #[tokio::test]
    async fn governance_quotas_and_security_hardening() {
        let state = legacy_guild_state().await;
        let app = router(state);
        let (t_admin, _id_admin) = register(&app, "hub_admin").await;
        let (t_mem, id_mem) = register(&app, "hub_member").await;
        let (t_mod, id_mod) = register(&app, "hub_helper").await;

        // 1. First server becomes Primary Hub Server
        let (st, main_g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_admin),
            json!({"name": "MainHub"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{main_g}");
        assert_eq!(main_g["is_primary"], true);
        let main_id = main_g["id"].as_str().unwrap().to_string();
        let main_inv = main_g["invite_code"].as_str().unwrap().to_string();

        // Regular user cannot create servers before joining or with default @everyone quota (0)
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds",
                Some(&t_mem),
                json!({"name": "Spam1"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&t_mem),
                json!({"code": main_inv})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&t_mod),
                json!({"code": main_inv})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds",
                Some(&t_mem),
                json!({"name": "Spam2"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Regular member without PERM_CREATE_INVITES gets invite_code redacted in list_guilds
        let (_, mem_guilds) = call(&app, "GET", "/api/guilds", Some(&t_mem), Value::Null).await;
        assert_eq!(mem_guilds[0]["invite_code"], "");

        let panel = admin_login(&app, "hub_admin").await;
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/hub/guilds/{main_id}/roles"),
                Some(&panel),
                json!({"name":"Creator","max_owned_servers":2})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, creator_role) = call(
            &app,
            "POST",
            &format!("/api/admin/hub/guilds/{main_id}/roles"),
            Some(&panel),
            json!({"name": "Creator", "color": "#23a55a", "permissions": 0, "position": 20}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{creator_role}");
        assert_eq!(creator_role["max_owned_servers"], 0);
        let creator_rid = creator_role["id"].as_str().unwrap().to_string();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/admin/roles/{creator_rid}/quota"),
                Some(&panel),
                json!({"max_owned_servers":2})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/guilds/{main_id}/roles/{creator_rid}"),
                Some(&t_admin),
                json!({"max_owned_servers":3})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/admin/hub/guilds/{main_id}/members/{id_mem}/roles"),
                Some(&panel),
                json!({"role_ids": [creator_rid]})
            )
            .await
            .0,
            StatusCode::OK
        );

        let (st, pol) = call(
            &app,
            "GET",
            "/api/instance/policy",
            Some(&t_mem),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pol["quota"]["max_owned_servers"], 2);
        assert_eq!(pol["quota"]["can_create_servers"], true);

        // Member can create 2 servers, 3rd is blocked
        let (st, s1) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_mem),
            json!({"name": "Sub1"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{s1}");
        assert_eq!(s1["is_primary"], false);
        let s1_id = s1["id"].as_str().unwrap().to_string();
        let s1_inv = s1["invite_code"].as_str().unwrap().to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds",
                Some(&t_mem),
                json!({"name": "Sub2"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds",
                Some(&t_mem),
                json!({"name": "Sub3"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Non-primary server owner CANNOT configure max_owned_servers on their server's roles
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{s1_id}/roles"),
                Some(&t_mem),
                json!({"name": "Sneaky", "max_owned_servers": 99})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 2. Privilege Escalation Prevention in Roles
        let (_, helper_role) = call(
            &app,
            "POST",
            &format!("/api/admin/hub/guilds/{main_id}/roles"),
            Some(&panel),
            json!({"name": "JuniorMod", "permissions": roles::PERM_MANAGE_ROLES, "position": 5}),
        )
        .await;
        let helper_rid = helper_role["id"].as_str().unwrap().to_string();
        call(
            &app,
            "PUT",
            &format!("/api/admin/hub/guilds/{main_id}/members/{id_mod}/roles"),
            Some(&panel),
            json!({"role_ids": [helper_rid]}),
        )
        .await;

        // JuniorMod cannot grant PERM_ADMINISTRATOR (does not hold it)
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{main_id}/roles"),
                Some(&t_mod),
                json!({"name": "Escalate", "permissions": roles::PERM_ADMINISTRATOR, "position": 2})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // JuniorMod cannot delete higher-ranked Creator role (pos 20 > pos 5)
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/guilds/{main_id}/roles/{creator_rid}"),
                Some(&t_mod),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 3. @everyone mention guard + verification_level + invites_paused
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{main_id}/channels"),
            Some(&t_admin),
            Value::Null,
        )
        .await;
        let general = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&t_mem),
                json!({"content": "@everyone wake up"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&t_admin),
                json!({"content": "@everyone announcement"})
            )
            .await
            .0,
            StatusCode::OK
        );

        // Verification level 1 blocks brand-new accounts from chatting; owner bypasses
        assert_eq!(
            call(
                &app,
                "PATCH",
                &format!("/api/admin/hub/guilds/{main_id}"),
                Some(&panel),
                json!({"verification_level": 1, "invites_paused": true})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&t_mem),
                json!({"content": "too new"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{general}/messages"),
                Some(&t_admin),
                json!({"content": "admin ok"})
            )
            .await
            .0,
            StatusCode::OK
        );

        // Paused invites block new joiner
        let (t_new, _) = register(&app, "latecomer").await;
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&t_new),
                json!({"code": main_inv})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 4. Instance Policy: Closed Registration & Auto-Join Primary
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/instance/policy",
                Some(&t_admin),
                json!({"registration_mode": "closed"})
            )
            .await
            .0,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&panel),
                json!({"registration_mode": "closed"})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "blocked_reg", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Re-open with auto_join_primary = true -> new user automatically joins MainHub!
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&panel),
                json!({"registration_mode": "open", "auto_join_primary": true})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (t_auto, _) = register(&app, "auto_joined_user").await;
        let (_, auto_gs) = call(&app, "GET", "/api/guilds", Some(&t_auto), Value::Null).await;
        assert!(
            auto_gs
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["id"] == main_id)
        );

        // 5. Ownership Transfer (requires owner password)
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_mod),
            json!({"code": s1_inv}),
        )
        .await;
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{s1_id}/transfer"),
                Some(&t_mem),
                json!({"target_user_id": id_mod, "password": "wrongpassword"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, tr) = call(
            &app,
            "POST",
            &format!("/api/guilds/{s1_id}/transfer"),
            Some(&t_mem),
            json!({"target_user_id": id_mod, "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{tr}");
        assert_eq!(tr["owner_id"], id_mod);
    }

    #[tokio::test]
    async fn default_squad_seed_and_drag_sort() {
        let mut state = legacy_guild_state().await;
        state.config.seed_default_guild = true;
        let app = router(state.clone());

        // 1. First user registers on fresh deploy -> automatically gets default Squad Hub Server!
        let (t_owner, owner_id) = register(&app, "founder1").await;
        let panel = admin_login(&app, "founder1").await;
        let (st, gs) = call(&app, "GET", "/api/guilds", Some(&t_owner), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        let arr = gs.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["name"], "Squad");
        assert_eq!(arr[0]["owner_id"], owner_id);
        assert_eq!(arr[0]["is_primary"], true);
        assert!(arr[0]["icon_updated_at"].is_i64());
        assert!(arr[0]["banner_updated_at"].is_i64());
        assert!(arr[0]["afk_channel_id"].is_string());
        let gid = arr[0]["id"].as_str().unwrap().to_string();

        // Bundled Squad icon & banner serve valid WebP images!
        let icon_req = Request::builder()
            .method("GET")
            .uri(format!("/api/guilds/{gid}/icon"))
            .body(Body::empty())
            .unwrap();
        let icon_res = app.clone().oneshot(icon_req).await.unwrap();
        assert_eq!(icon_res.status(), StatusCode::OK);
        assert_eq!(
            icon_res.headers().get("content-type").unwrap(),
            "image/webp"
        );
        let banner_req = Request::builder()
            .method("GET")
            .uri(format!("/api/guilds/{gid}/banner"))
            .body(Body::empty())
            .unwrap();
        let banner_res = app.clone().oneshot(banner_req).await.unwrap();
        assert_eq!(banner_res.status(), StatusCode::OK);
        assert_eq!(
            banner_res.headers().get("content-type").unwrap(),
            "image/webp"
        );

        // Verify default categories, channels, roles, and guide messages exist
        let (_, cats) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/categories"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let cat_arr = cats.as_array().unwrap();
        assert_eq!(cat_arr.len(), 3);
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let chan_arr = chans.as_array().unwrap();
        assert_eq!(chan_arr.len(), 10);
        let guide_ch = chan_arr
            .iter()
            .find(|c| c["name"] == "tiscord-guide")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (_, guide_msgs) = call(
            &app,
            "GET",
            &format!("/api/channels/{guide_ch}/messages"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(guide_msgs.as_array().unwrap().len(), 1);
        assert!(
            guide_msgs[0]["content"]
                .as_str()
                .unwrap()
                .contains("Tiscord Feature Guide")
        );
        assert!(guide_msgs[0]["pinned_at"].is_i64());

        // Verify default DJ role exists with PERM_MANAGE_MUSIC and is wired into music_settings.
        let (_, hub_roles) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/roles"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let dj_role = hub_roles
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "DJ")
            .expect("default DJ role seeded on Hub");
        let dj_perms = dj_role["permissions"].as_i64().unwrap();
        assert_ne!(dj_perms & roles::PERM_MANAGE_MUSIC, 0);
        let dj_rid = dj_role["id"].as_str().unwrap().to_string();
        let mirrored: String =
            sqlx::query_scalar("SELECT dj_role_id FROM music_settings WHERE guild_id=?")
                .bind(&gid)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(mirrored, dj_rid);
        let (status, _) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/music/state"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // 2. Second user registers -> automatically joined into Squad, read-only in #tiscord-guide, cannot create servers!
        let (t_mem, _) = register(&app, "newcomer").await;
        let (_, mem_gs) = call(&app, "GET", "/api/guilds", Some(&t_mem), Value::Null).await;
        assert_eq!(mem_gs.as_array().unwrap().len(), 1);
        assert_eq!(mem_gs[0]["id"], gid);
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/channels/{guide_ch}/messages"),
                Some(&t_mem),
                json!({"content": "spam"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds",
                Some(&t_mem),
                json!({"name": "RogueServer"})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 3. Drag & Sort: reorder categories
        let cat_ids: Vec<String> = cat_arr
            .iter()
            .rev()
            .map(|c| c["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid}/categories/reorder"),
                Some(&t_mem),
                json!({"ids": cat_ids})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/admin/hub/guilds/{gid}/categories/reorder"),
            Some(&panel),
            json!({"ids": cat_ids}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (_, cats2) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/categories"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(cats2[0]["id"], cat_ids[0]);
        assert_eq!(cats2[2]["id"], cat_ids[2]);

        // 4. Drag & Sort: reorder channels and move a channel across categories
        let c_general = chan_arr.iter().find(|c| c["name"] == "general").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let c_offtopic = chan_arr.iter().find(|c| c["name"] == "off-topic").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let target_cat = cat_ids[0].clone();
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/admin/hub/guilds/{gid}/channels/reorder"),
            Some(&panel),
            json!({
                "items": [
                    { "id": c_offtopic, "category_id": target_cat, "position": 0 },
                    { "id": c_general, "category_id": target_cat, "position": 1 }
                ]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (_, chans2) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let off_after = chans2
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == c_offtopic)
            .unwrap();
        assert_eq!(off_after["category_id"], target_cat);
        assert_eq!(off_after["position"], 0);

        // 5. Drag & Sort: reorder custom roles
        let (_, roles_before) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/roles"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let custom_ids: Vec<String> = roles_before
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| !r["is_default"].as_bool().unwrap())
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(custom_ids.len(), 6);
        let mut flipped = custom_ids.clone();
        flipped.swap(1, 2); // swap Moderator & VIP
        let (st, roles_after) = call(
            &app,
            "PUT",
            &format!("/api/admin/hub/guilds/{gid}/roles/reorder"),
            Some(&panel),
            json!({ "ids": flipped }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{roles_after}");
        let custom_after: Vec<String> = roles_after
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| !r["is_default"].as_bool().unwrap())
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(custom_after, flipped);
    }

    #[tokio::test]
    async fn node_info_discovery_and_admin_update() {
        let state = test_state().await;
        let app = router(state);

        // Public discovery requires no auth and exposes capabilities + persistent node_id.
        let (st, info1) = call(&app, "GET", "/api/node/info", None, Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{info1}");
        let node_id = info1["node_id"].as_str().unwrap().to_string();
        assert!(!node_id.is_empty());
        let caps: Vec<&str> = info1["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(caps.contains(&"multi-node-v1"));
        assert!(caps.contains(&"key-auth-v1"));
        assert!(caps.contains(&"pq-e2ee-v1"));
        assert!(caps.contains(&"voice-sframe-256"));

        // First registered user becomes instance owner; second user is regular member.
        register(&app, "node_admin").await;
        let panel = admin_login(&app, "node_admin").await;
        let (t_user, _) = register(&app, "node_member").await;

        let (st, _) = call(
            &app,
            "PATCH",
            "/api/node/info",
            Some(&t_user),
            json!({ "name": "Hijacked", "region": "Mars", "country_code": "XX" }),
        )
        .await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

        let (st, updated) = call(
            &app,
            "PATCH",
            "/api/admin/node",
            Some(&panel),
            json!({ "name": "Tehran Private Node", "region": "Tehran, IR", "country_code": "ir" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{updated}");
        assert_eq!(updated["node_id"], node_id);
        assert_eq!(updated["name"], "Tehran Private Node");
        assert_eq!(updated["region"], "Tehran, IR");
        assert_eq!(updated["country_code"], "IR");
    }

    #[tokio::test]
    async fn unified_key_auth_challenge_verify_link_and_vault() {
        use tiscord_crypto::{
            auth_challenge_message, decrypt_recovery_vault, ed25519_sign, encrypt_recovery_vault,
            generate_identity_keypair,
        };

        let state = test_state().await;
        let app = router(state.clone());
        let kp = generate_identity_keypair().unwrap();

        let denied = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({"identity_pubkey": kp.public_b64, "host":"https://unconfigured.invalid"}),
        )
        .await;
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
        // 1. Challenge -> wrong host signature fails (anti-phishing domain binding)
        let (st, ch1) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ch1}");
        let wrong_msg = auth_challenge_message(
            ch1["node_id"].as_str().unwrap(),
            "evil.attacker.com",
            ch1["nonce"].as_str().unwrap(),
            ch1["expires_at"].as_i64().unwrap(),
        );
        let wrong_sig = ed25519_sign(&kp.secret_b64, wrong_msg.as_bytes()).unwrap();
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/key/verify",
            None,
            json!({
                "identity_pubkey": kp.public_b64,
                "nonce": ch1["nonce"],
                "signature": wrong_sig,
                "preferred_username": "matin_key"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 2. Fresh challenge -> valid signature creates account and logs in
        let (st, ch2) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let msg2 = auth_challenge_message(
            ch2["node_id"].as_str().unwrap(),
            ch2["host"].as_str().unwrap(),
            ch2["nonce"].as_str().unwrap(),
            ch2["expires_at"].as_i64().unwrap(),
        );
        let sig2 = ed25519_sign(&kp.secret_b64, msg2.as_bytes()).unwrap();
        let (st, auth1) = call(
            &app,
            "POST",
            "/api/auth/key/verify",
            None,
            json!({
                "identity_pubkey": kp.public_b64,
                "nonce": ch2["nonce"],
                "signature": sig2,
                "preferred_username": "matin_key"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{auth1}");
        assert_eq!(auth1["created"], true);
        assert_eq!(auth1["user"]["username"], "matin_key");
        assert_eq!(auth1["user"]["identity_pubkey"], kp.public_b64);
        let uid1 = auth1["user"]["id"].as_str().unwrap().to_string();
        let code = admin::issue_code(&state.db).await.unwrap();
        let (_, session) = call(
            &app,
            "POST",
            "/api/admin/session",
            None,
            json!({"code":code}),
        )
        .await;
        let panel = session["token"].as_str().unwrap();

        // Replaying the consumed nonce is rejected.
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/key/verify",
            None,
            json!({
                "identity_pubkey": kp.public_b64,
                "nonce": ch2["nonce"],
                "signature": sig2,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 3. Close registrations -> brand-new key is blocked (403), existing key still logs in!
        let (st, _) = call(
            &app,
            "PUT",
            "/api/admin/policy",
            Some(panel),
            json!({ "registration_mode": "closed" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let kp_new = generate_identity_keypair().unwrap();
        let (_, ch_new) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp_new.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        let msg_new = auth_challenge_message(
            ch_new["node_id"].as_str().unwrap(),
            ch_new["host"].as_str().unwrap(),
            ch_new["nonce"].as_str().unwrap(),
            ch_new["expires_at"].as_i64().unwrap(),
        );
        let sig_new = ed25519_sign(&kp_new.secret_b64, msg_new.as_bytes()).unwrap();
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/key/verify",
            None,
            json!({
                "identity_pubkey": kp_new.public_b64,
                "nonce": ch_new["nonce"],
                "signature": sig_new,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Existing identity still logs in cleanly when registrations are closed.
        let (_, ch3) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        let msg3 = auth_challenge_message(
            ch3["node_id"].as_str().unwrap(),
            ch3["host"].as_str().unwrap(),
            ch3["nonce"].as_str().unwrap(),
            ch3["expires_at"].as_i64().unwrap(),
        );
        let sig3 = ed25519_sign(&kp.secret_b64, msg3.as_bytes()).unwrap();
        let (st, auth2) = call(
            &app,
            "POST",
            "/api/auth/key/verify",
            None,
            json!({
                "identity_pubkey": kp.public_b64,
                "nonce": ch3["nonce"],
                "signature": sig3,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(auth2["created"], false);
        assert_eq!(auth2["user"]["id"], uid1);

        // 4. Re-open registrations -> link a Master Identity to a legacy password user.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(panel),
                json!({ "registration_mode": "open" })
            )
            .await
            .0,
            StatusCode::OK
        );
        let (pw_tok, pw_uid) = register(&app, "legacy_pw_user").await;
        let kp_link = generate_identity_keypair().unwrap();
        let (_, ch_l) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp_link.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        let msg_l = auth_challenge_message(
            ch_l["node_id"].as_str().unwrap(),
            &format!("{}\nlink:{pw_uid}", ch_l["host"].as_str().unwrap()),
            ch_l["nonce"].as_str().unwrap(),
            ch_l["expires_at"].as_i64().unwrap(),
        );
        let sig_l = ed25519_sign(&kp_link.secret_b64, msg_l.as_bytes()).unwrap();
        let (st, linked) = call(
            &app,
            "POST",
            "/api/auth/key/link",
            Some(&pw_tok),
            json!({
                "identity_pubkey": kp_link.public_b64,
                "nonce": ch_l["nonce"],
                "signature": sig_l,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{linked}");
        assert_eq!(linked["linked"], true);

        // 5. Zero-Knowledge Argon2id + AES-256-GCM Recovery Vault roundtrip.
        let secret_payload = format!(r#"{{"uid":"{pw_uid}","sk":"{}"}}"#, kp_link.secret_b64);
        let vault =
            encrypt_recovery_vault("recovery-passphrase-2026", secret_payload.as_bytes()).unwrap();
        let kdf_params = serde_json::to_string(&vault).unwrap();
        let (st, _) = call(
            &app,
            "PUT",
            "/api/me/vault",
            Some(&pw_tok),
            json!({ "kdf_params": kdf_params, "encrypted_vault": vault.ciphertext_b64 }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, got) = call(&app, "GET", "/api/me/vault", Some(&pw_tok), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got["exists"], true);
        let restored: tiscord_crypto::EncryptedVault =
            serde_json::from_str(got["kdf_params"].as_str().unwrap()).unwrap();
        let plain = decrypt_recovery_vault("recovery-passphrase-2026", &restored).unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), secret_payload);

        // 6. Replacing a linked identity revokes old devices and clears stale vaults, while default link rejects overwrite.
        let dev_sign = generate_identity_keypair().unwrap();
        let dev_xw = tiscord_crypto::generate_xwing_keypair().unwrap();
        let bind_msg = tiscord_crypto::device_binding_message(
            &pw_uid,
            "dev-old-1",
            &dev_sign.public_b64,
            &dev_xw.public_b64,
        );
        let bind_sig = ed25519_sign(&kp_link.secret_b64, bind_msg.as_bytes()).unwrap();
        let (st, _) = call(
            &app,
            "POST",
            "/api/e2ee/devices",
            Some(&pw_tok),
            json!({
                "device_id": "dev-old-1",
                "label": "Old Device",
                "sign_pubkey": dev_sign.public_b64,
                "xwing_pubkey": dev_xw.public_b64,
                "identity_sig": bind_sig,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let kp_replace = generate_identity_keypair().unwrap();
        let (_, ch_r1) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp_replace.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        let msg_r1 = auth_challenge_message(
            ch_r1["node_id"].as_str().unwrap(),
            &format!("{}\nlink:{pw_uid}", ch_r1["host"].as_str().unwrap()),
            ch_r1["nonce"].as_str().unwrap(),
            ch_r1["expires_at"].as_i64().unwrap(),
        );
        let sig_r1 = ed25519_sign(&kp_replace.secret_b64, msg_r1.as_bytes()).unwrap();
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth/key/link",
            Some(&pw_tok),
            json!({
                "identity_pubkey": kp_replace.public_b64,
                "nonce": ch_r1["nonce"],
                "signature": sig_r1,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        let (_, ch_r2) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({ "identity_pubkey": kp_replace.public_b64, "host": "https://iran.tiscord.local" }),
        )
        .await;
        let msg_r2 = auth_challenge_message(
            ch_r2["node_id"].as_str().unwrap(),
            &format!("{}\nlink:{pw_uid}", ch_r2["host"].as_str().unwrap()),
            ch_r2["nonce"].as_str().unwrap(),
            ch_r2["expires_at"].as_i64().unwrap(),
        );
        let sig_r2 = ed25519_sign(&kp_replace.secret_b64, msg_r2.as_bytes()).unwrap();
        let (st, replaced) = call(
            &app,
            "POST",
            "/api/auth/key/link",
            Some(&pw_tok),
            json!({
                "identity_pubkey": kp_replace.public_b64,
                "nonce": ch_r2["nonce"],
                "signature": sig_r2,
                "replace": true,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{replaced}");
        assert_eq!(replaced["replaced"], true);

        let (st, devs) = call(
            &app,
            "GET",
            &format!("/api/e2ee/users/{pw_uid}/devices"),
            Some(&pw_tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(devs["identity_pubkey"], kp_replace.public_b64);
        assert_eq!(devs["devices"].as_array().unwrap().len(), 0);

        let (st, vault_after) =
            call(&app, "GET", "/api/me/vault", Some(&pw_tok), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(vault_after["exists"], false);
    }

    #[tokio::test]
    async fn pq_e2ee_server_full_lifecycle_and_ssh_defenses() {
        use tiscord_crypto::{
            CIPHERSUITE_ID, auth_challenge_message, commit_header_message, decrypt_group_message,
            derive_epoch_secret, derive_epoch_verification_code, device_binding_message,
            ed25519_sign, ed25519_verify, encrypt_group_message, generate_identity_keypair,
            generate_xwing_keypair, key_package_message, random_bytes, unwrap_epoch_secret,
            wrap_epoch_secret,
        };

        let state = test_state().await;
        let app = router(state.clone());

        // Helper: key-auth login + return (token, user_id, master_kp)
        async fn key_login(
            app: &Router,
            uname: &str,
        ) -> (String, String, tiscord_crypto::IdentityKeypair) {
            let kp = generate_identity_keypair().unwrap();
            let (_, ch) = call(
                app,
                "POST",
                "/api/auth/key/challenge",
                None,
                json!({ "identity_pubkey": kp.public_b64, "host": "https://ir.example" }),
            )
            .await;
            let msg = auth_challenge_message(
                ch["node_id"].as_str().unwrap(),
                ch["host"].as_str().unwrap(),
                ch["nonce"].as_str().unwrap(),
                ch["expires_at"].as_i64().unwrap(),
            );
            let sig = ed25519_sign(&kp.secret_b64, msg.as_bytes()).unwrap();
            let (st, res) = call(
                app,
                "POST",
                "/api/auth/key/verify",
                None,
                json!({
                    "identity_pubkey": kp.public_b64,
                    "nonce": ch["nonce"],
                    "signature": sig,
                    "preferred_username": uname,
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{res}");
            (
                res["token"].as_str().unwrap().to_string(),
                res["user"]["id"].as_str().unwrap().to_string(),
                kp,
            )
        }

        let (ta, ida, master_a) = key_login(&app, "pq_alice").await;
        let (tb, idb, master_b) = key_login(&app, "pq_bob").await;

        let dev_a_sign = generate_identity_keypair().unwrap();
        let dev_a_xw = generate_xwing_keypair().unwrap();
        let dev_b_sign = generate_identity_keypair().unwrap();
        let dev_b_xw = generate_xwing_keypair().unwrap();

        // Forged device binding signature must be rejected (403).
        let bad_sig = ed25519_sign(&master_b.secret_b64, b"wrong-payload").unwrap();
        let (st, _) = call(
            &app,
            "POST",
            "/api/e2ee/devices",
            Some(&ta),
            json!({
                "device_id": "dev-a1",
                "label": "Alice Desktop",
                "sign_pubkey": dev_a_sign.public_b64,
                "xwing_pubkey": dev_a_xw.public_b64,
                "identity_sig": bad_sig,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Register valid devices for Alice and Bob.
        let bind_a =
            device_binding_message(&ida, "dev-a1", &dev_a_sign.public_b64, &dev_a_xw.public_b64);
        let sig_a = ed25519_sign(&master_a.secret_b64, bind_a.as_bytes()).unwrap();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/e2ee/devices",
                Some(&ta),
                json!({
                    "device_id": "dev-a1",
                    "label": "Alice Desktop",
                    "sign_pubkey": dev_a_sign.public_b64,
                    "xwing_pubkey": dev_a_xw.public_b64,
                    "identity_sig": sig_a,
                }),
            )
            .await
            .0,
            StatusCode::OK
        );

        let bind_b =
            device_binding_message(&idb, "dev-b1", &dev_b_sign.public_b64, &dev_b_xw.public_b64);
        let sig_b = ed25519_sign(&master_b.secret_b64, bind_b.as_bytes()).unwrap();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/e2ee/devices",
                Some(&tb),
                json!({
                    "device_id": "dev-b1",
                    "label": "Bob Laptop",
                    "sign_pubkey": dev_b_sign.public_b64,
                    "xwing_pubkey": dev_b_xw.public_b64,
                    "identity_sig": sig_b,
                }),
            )
            .await
            .0,
            StatusCode::OK
        );

        // Upload & claim one-time signed X-Wing KeyPackage for Bob.
        let otk = generate_xwing_keypair().unwrap();
        let kp_msg = key_package_message("kp-1", "dev-b1", CIPHERSUITE_ID, &otk.public_b64);
        let kp_sig = ed25519_sign(&dev_b_sign.secret_b64, kp_msg.as_bytes()).unwrap();
        let (st, up_kp) = call(
            &app,
            "POST",
            "/api/e2ee/key-packages",
            Some(&tb),
            json!({
                "device_id": "dev-b1",
                "packages": [{ "id": "kp-1", "xwing_pubkey": otk.public_b64, "signature": kp_sig }]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{up_kp}");
        assert_eq!(up_kp["uploaded"], 1);
        let (st, c1) = call(
            &app,
            "POST",
            "/api/e2ee/key-packages/claim",
            Some(&ta),
            json!({"device_id": "dev-b1"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(c1["one_time"], true);
        assert_eq!(c1["xwing_pubkey"], otk.public_b64);
        let (st, c2) = call(
            &app,
            "POST",
            "/api/e2ee/key-packages/claim",
            Some(&ta),
            json!({"device_id": "dev-b1"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(c2["one_time"], false);
        assert_eq!(c2["xwing_pubkey"], dev_b_xw.public_b64);

        // Alice creates an encrypted guild (permanent PQ-E2EE, admin_approve mode).
        reserve_primary(&state).await;
        let (st, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({ "name": "Iran Secret Ops", "is_encrypted": true, "e2ee_admission_mode": "admin_approve" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{g}");
        assert_eq!(g["is_encrypted"], true);
        assert_eq!(g["e2ee_suite"], CIPHERSUITE_ID);
        assert_eq!(g["e2ee_admission_mode"], "admin_approve");
        let gid = g["id"].as_str().unwrap().to_string();
        let invite = g["invite_code"].as_str().unwrap().to_string();

        // Attempting to downgrade is_encrypted via PATCH is ignored / impossible.
        let (st, g_patched) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}"),
            Some(&ta),
            json!({ "name": "Iran Secret Ops v2", "is_encrypted": false }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(g_patched["is_encrypted"], true);

        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let general = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // SSH / Plaintext Defense 1: plaintext message in encrypted guild is REJECTED (400).
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{general}/messages"),
            Some(&ta),
            json!({ "content": "leaked plaintext" }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // SSH / Plaintext Defense 2: server-side LIKE search (?q=) is DISABLED (400).
        let (st, _) = call(
            &app,
            "GET",
            &format!("/api/channels/{general}/messages?q=secret"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // SSH / Plaintext Defense 3: encrypted attachment upload restricts filename/mime to blob.enc / octet-stream.
        let boundary = "----pqtest";
        let up_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"scope\"\r\n\r\nchannel\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"scope_id\"\r\n\r\n{general}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob.enc\"\r\nContent-Type: application/octet-stream\r\n\r\nCIPHERTEXT_BYTES\r\n\
             --{boundary}--\r\n"
        );
        let up_req = Request::builder()
            .method("POST")
            .uri("/api/uploads")
            .header("authorization", format!("Bearer {ta}"))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(up_body))
            .unwrap();
        let up_res = app.clone().oneshot(up_req).await.unwrap();
        assert_eq!(up_res.status(), StatusCode::OK);
        let up_json: Value =
            serde_json::from_slice(&up_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(up_json["filename"], "blob.enc");
        assert_eq!(up_json["mime"], "application/octet-stream");

        // Alice commits Epoch 1 (only Alice's device).
        use crate::e2ee::digest;
        let signed = |env: &tiscord_crypto::EncryptedEnvelope, group: &str| {
            let bytes = json!([
                "tiscord-message-v1",
                group,
                ida,
                env.e,
                env.d,
                env.c,
                env.salt,
                env.n,
                env.ct
            ])
            .to_string();
            let mut out = json!(env);
            out["sig"] = json!(ed25519_sign(&dev_a_sign.secret_b64, bytes.as_bytes()).unwrap());
            out.to_string()
        };
        let ent1 = random_bytes::<32>().unwrap();
        let r1_json = json!([{"device_id":"dev-a1","user_id":ida,"sign_pubkey":dev_a_sign.public_b64,"identity_pubkey":master_a.public_b64,"xwing_pubkey":dev_a_xw.public_b64,"identity_sig":sig_a}]).to_string();
        let r1_hash = &digest(&r1_json);
        let e1_secret = derive_epoch_secret(None, &ent1, &general, 1, r1_hash, "").unwrap();
        let (w1_a_ct, w1_a_wrap) =
            wrap_epoch_secret(&general, 1, "dev-a1", &dev_a_xw.public_b64, &e1_secret).unwrap();
        let wh1 = &digest(&format!(
            "dev-a1::{}",
            digest(&format!("{w1_a_ct}:{w1_a_wrap}"))
        ));
        let hdr1 = commit_header_message(&general, 1, "", r1_hash, wh1, &ida, "dev-a1");
        let csig1 = ed25519_sign(&dev_a_sign.secret_b64, hdr1.as_bytes()).unwrap();

        // Forged commit signature rejected (403).
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/e2ee/groups/{general}/commit"),
            Some(&ta),
            json!({
                "guild_id": gid, "scope": "text", "epoch": 1, "prev_epoch_hash": "",
                "roster_json": r1_json, "roster_hash": r1_hash, "wraps_hash": wh1,
                "committer_device_id": "dev-a1", "signature": bad_sig,
                "wraps": [{ "target_device_id": "dev-a1", "xwing_ct": w1_a_ct, "wrapped_secret": w1_a_wrap }]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Valid Epoch 1 commit succeeds, duplicate Epoch 1 fails with 409 Conflict.
        let commit1_body = json!({
            "guild_id": gid, "scope": "text", "epoch": 1, "prev_epoch_hash": "",
            "roster_json": r1_json, "roster_hash": r1_hash, "wraps_hash": wh1,
            "committer_device_id": "dev-a1", "signature": csig1,
            "wraps": [{ "target_device_id": "dev-a1", "xwing_ct": w1_a_ct, "wrapped_secret": w1_a_wrap }]
        });
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/e2ee/groups/{general}/commit"),
                Some(&ta),
                commit1_body.clone()
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/e2ee/groups/{general}/commit"),
                Some(&ta),
                commit1_body
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        // Alice sends an Epoch 1 encrypted message (Bob won't be able to read it -> Forward Secrecy).
        let env1 = encrypt_group_message(
            &e1_secret,
            &general,
            1,
            "dev-a1",
            1,
            br#"{"v":1,"text":"epoch1-secret"}"#,
        )
        .unwrap();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{general}/messages"),
            Some(&ta),
            json!({
                "content": signed(&env1, &general),
                "encryption_version": 1,
                "e2ee_epoch": 1,
                "sender_device_id": "dev-a1",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Bob joins guild & requests Zero-Trust key admission -> pending, cannot self-approve!
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(&tb),
                json!({ "code": invite })
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, adm_req) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/e2ee/admission"),
            Some(&tb),
            json!({ "device_id": "dev-b1" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{adm_req}");
        assert_eq!(adm_req["status"], "pending");
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/guilds/{gid}/e2ee/admissions/dev-b1"),
                Some(&tb),
                json!({"approve": true})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Alice approves Bob and commits Epoch 2 wrapping keys with X-Wing for both Alice & Bob!
        let (_, directory) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/e2ee/devices"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let nonce = directory
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["device_id"] == "dev-b1")
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap();
        let admission = format!(
            "tiscord-admit-v1\n{gid}\n{nonce}\n{idb}\ndev-b1\n{}\n{sig_b}",
            master_b.public_b64
        );
        let proof = ed25519_sign(&master_a.secret_b64, admission.as_bytes()).unwrap();
        let (st, adm_ok) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/e2ee/admissions/dev-b1"),
            Some(&ta),
            json!({ "approve": true, "proof": proof }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{adm_ok}");
        assert_eq!(adm_ok["status"], "admitted");

        // A hidden guild still distributes the keys needed to encrypt for a shared channel.
        let base = format!("/api/guilds/{gid}");
        assert_eq!(
            call(
                &app,
                "PATCH",
                &base,
                Some(&ta),
                json!({"hide_members":true})
            )
            .await
            .0,
            StatusCode::OK
        );
        let devices = format!("{base}/e2ee/devices");
        let (_, own) = call(&app, "GET", &devices, Some(&tb), Value::Null).await;
        assert_eq!(own.as_array().unwrap().len(), 1);
        assert_eq!(own[0]["user_id"], idb);
        let scoped = format!("{devices}?group_id={general}");
        let (_, keys) = call(&app, "GET", &scoped, Some(&tb), Value::Null).await;
        let peer = keys
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["device_id"] == "dev-a1")
            .unwrap();
        assert_eq!(peer["username"], "");
        assert_eq!(peer["device_label"], "");
        assert_eq!(peer["identity_pubkey"], master_a.public_b64);

        assert_eq!(call(&app, "POST", &format!("/api/channels/{general}/messages"), Some(&ta),
            json!({"content": signed(&env1,&general), "encryption_version":1,"sender_device_id":"dev-a1","e2ee_epoch":1})).await.0,
            StatusCode::CONFLICT);
        let prev = &digest(&csig1);
        let ent2 = random_bytes::<32>().unwrap();
        let r2_json = json!([
            {"device_id":"dev-a1","user_id":ida,"sign_pubkey":dev_a_sign.public_b64,"identity_pubkey":master_a.public_b64,"xwing_pubkey":dev_a_xw.public_b64,"identity_sig":sig_a},
            {"device_id":"dev-b1","user_id":idb,"sign_pubkey":dev_b_sign.public_b64,"identity_pubkey":master_b.public_b64,"xwing_pubkey":dev_b_xw.public_b64,"identity_sig":sig_b}
        ]).to_string();
        let r2_hash = &digest(&r2_json);
        let e2_secret =
            derive_epoch_secret(Some(&e1_secret), &ent2, &general, 2, r2_hash, prev).unwrap();
        let (w2_a_ct, w2_a_wrap) =
            wrap_epoch_secret(&general, 2, "dev-a1", &dev_a_xw.public_b64, &e2_secret).unwrap();
        let (w2_b_ct, w2_b_wrap) =
            wrap_epoch_secret(&general, 2, "dev-b1", &dev_b_xw.public_b64, &e2_secret).unwrap();
        let wh2 = &digest(&format!(
            "dev-a1::{}\ndev-b1::{}",
            digest(&format!("{w2_a_ct}:{w2_a_wrap}")),
            digest(&format!("{w2_b_ct}:{w2_b_wrap}"))
        ));
        let hdr2 = commit_header_message(&general, 2, prev, r2_hash, wh2, &ida, "dev-a1");
        let csig2 = ed25519_sign(&dev_a_sign.secret_b64, hdr2.as_bytes()).unwrap();
        let (st, c2_res) = call(
            &app,
            "POST",
            &format!("/api/e2ee/groups/{general}/commit"),
            Some(&ta),
            json!({
                "guild_id": gid, "scope": "text", "epoch": 2, "prev_epoch_hash": prev,
                "roster_json": r2_json, "roster_hash": r2_hash, "wraps_hash": wh2,
                "committer_device_id": "dev-a1", "signature": csig2,
                "wraps": [
                    { "target_device_id": "dev-a1", "xwing_ct": w2_a_ct, "wrapped_secret": w2_a_wrap },
                    { "target_device_id": "dev-b1", "xwing_ct": w2_b_ct, "wrapped_secret": w2_b_wrap }
                ]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c2_res}");

        // Alice sends Epoch 2 encrypted message, pins it, opens encrypted thread & replies.
        let env2 = encrypt_group_message(
            &e2_secret,
            &general,
            2,
            "dev-a1",
            1,
            r#"{"v":1,"text":"سلام از سرور ایران!"}"#.as_bytes(),
        )
        .unwrap();
        let (st, m2) = call(
            &app,
            "POST",
            &format!("/api/channels/{general}/messages"),
            Some(&ta),
            json!({
                "content": signed(&env2, &general),
                "encryption_version": 1,
                "e2ee_epoch": 2,
                "sender_device_id": "dev-a1",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{m2}");
        let m2_id = m2["id"].as_str().unwrap().to_string();

        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/channels/{general}/pins/{m2_id}"),
                Some(&ta),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let (st, thread) = call(
            &app,
            "POST",
            &format!("/api/channels/{general}/messages/{m2_id}/thread"),
            Some(&ta),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{thread}");
        assert_eq!(thread["name"], "Encrypted Thread");
        let tid = thread["id"].as_str().unwrap().to_string();

        // Plaintext thread reply in encrypted guild is REJECTED (400).
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/threads/{tid}/messages"),
                Some(&ta),
                json!({"content": "oops plain"})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let env_t = encrypt_group_message(
            &e2_secret,
            &general,
            2,
            "dev-a1",
            2,
            br#"{"v":1,"text":"encrypted thread reply"}"#,
        )
        .unwrap();
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/threads/{tid}/messages"),
                Some(&ta),
                json!({
                    "content": signed(&env_t, &general),
                    "encryption_version": 1,
                    "e2ee_epoch": 2,
                    "sender_device_id": "dev-a1",
                }),
            )
            .await
            .0,
            StatusCode::OK
        );

        // Bob syncs group state: Epoch 1 has NO wrap for Bob (Forward Secrecy); Epoch 2 unwraps & decrypts!
        let (st, gst) = call(
            &app,
            "GET",
            &format!("/api/e2ee/groups/{general}/state?device_id=dev-b1&since_epoch=0"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{gst}");
        let commits = gst["commits"].as_array().unwrap();
        assert_eq!(commits.len(), 2);
        assert!(
            commits[0]["xwing_ct"].is_null(),
            "Bob must NOT receive Epoch 1 wrap"
        );
        let c2 = &commits[1];
        let verify_hdr = commit_header_message(
            &general,
            c2["epoch"].as_u64().unwrap(),
            c2["prev_epoch_hash"].as_str().unwrap(),
            c2["roster_hash"].as_str().unwrap(),
            c2["wraps_hash"].as_str().unwrap(),
            c2["committer_user_id"].as_str().unwrap(),
            c2["committer_device_id"].as_str().unwrap(),
        );
        ed25519_verify(
            &dev_a_sign.public_b64,
            verify_hdr.as_bytes(),
            c2["signature"].as_str().unwrap(),
        )
        .unwrap();

        let bob_secret = unwrap_epoch_secret(
            &general,
            2,
            "dev-b1",
            &dev_b_xw.seed_b64,
            c2["xwing_ct"].as_str().unwrap(),
            c2["wrapped_secret"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(*bob_secret, *e2_secret);
        assert_eq!(
            derive_epoch_verification_code(&bob_secret, &general, 2, r2_hash).unwrap(),
            derive_epoch_verification_code(&e2_secret, &general, 2, r2_hash).unwrap(),
        );

        // Bob decrypts channel message, pinned message, and thread reply!
        let (_, hist) = call(
            &app,
            "GET",
            &format!("/api/channels/{general}/messages"),
            Some(&tb),
            Value::Null,
        )
        .await;
        let wire_m2: tiscord_crypto::EncryptedEnvelope =
            serde_json::from_str(hist[1]["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(decrypt_group_message(&bob_secret, &general, &wire_m2).unwrap())
                .unwrap(),
            r#"{"v":1,"text":"سلام از سرور ایران!"}"#
        );

        let (_, pins) = call(
            &app,
            "GET",
            &format!("/api/channels/{general}/pins"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(pins[0]["encryption_version"], 1);
        let wire_pin: tiscord_crypto::EncryptedEnvelope =
            serde_json::from_str(pins[0]["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(decrypt_group_message(&bob_secret, &general, &wire_pin).unwrap())
                .unwrap(),
            r#"{"v":1,"text":"سلام از سرور ایران!"}"#
        );

        let (_, tmsgs) = call(
            &app,
            "GET",
            &format!("/api/threads/{tid}/messages"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(tmsgs[0]["encryption_version"], 1);
        let wire_tm: tiscord_crypto::EncryptedEnvelope =
            serde_json::from_str(tmsgs[0]["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(decrypt_group_message(&bob_secret, &general, &wire_tm).unwrap())
                .unwrap(),
            r#"{"v":1,"text":"encrypted thread reply"}"#
        );

        // Optional PQ-E2EE 1-on-1 DM between friends!
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/friends",
                Some(&ta),
                json!({"username": "pq_bob"})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/friends/{ida}/accept"),
                Some(&tb),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let dm_gid = if ida < idb {
            format!("dm:{ida}:{idb}")
        } else {
            format!("dm:{idb}:{ida}")
        };
        let dm_secret = derive_epoch_secret(
            None,
            &random_bytes::<32>().unwrap(),
            &dm_gid,
            1,
            "dm-r1",
            "",
        )
        .unwrap();
        let (dca, dwa) =
            wrap_epoch_secret(&dm_gid, 1, "dev-a1", &dev_a_xw.public_b64, &dm_secret).unwrap();
        let (dcb, dwb) =
            wrap_epoch_secret(&dm_gid, 1, "dev-b1", &dev_b_xw.public_b64, &dm_secret).unwrap();
        let dwh = digest(&format!(
            "dev-a1::{}\ndev-b1::{}",
            digest(&format!("{dca}:{dwa}")),
            digest(&format!("{dcb}:{dwb}"))
        ));
        let dh = commit_header_message(&dm_gid, 1, "", r2_hash, &dwh, &ida, "dev-a1");
        let ds = ed25519_sign(&dev_a_sign.secret_b64, dh.as_bytes()).unwrap();
        assert_eq!(call(&app,"POST",&format!("/api/e2ee/groups/{dm_gid}/commit"),Some(&ta),json!({
            "scope":"dm","epoch":1,"roster_json":r2_json,"roster_hash":r2_hash,"wraps_hash":dwh,
            "committer_device_id":"dev-a1","signature":ds,"wraps":[
                {"target_device_id":"dev-a1","xwing_ct":dca,"wrapped_secret":dwa},
                {"target_device_id":"dev-b1","xwing_ct":dcb,"wrapped_secret":dwb}]
        })).await.0, StatusCode::OK);
        let dm_env = encrypt_group_message(
            &dm_secret,
            &dm_gid,
            1,
            "dev-a1",
            1,
            br#"{"v":1,"text":"private pq dm"}"#,
        )
        .unwrap();
        let (st, dm_out) = call(
            &app,
            "POST",
            &format!("/api/dms/{idb}/messages"),
            Some(&ta),
            json!({
                "content": signed(&dm_env, &dm_gid),
                "encryption_version": 1,
                "e2ee_epoch": 1,
                "sender_device_id": "dev-a1",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{dm_out}");
        assert_eq!(dm_out["encryption_version"], 1);
        // Server LIKE search excludes encrypted DMs (0 hits even when querying JSON token "XWING").
        let (_, dm_hits) = call(
            &app,
            "GET",
            &format!("/api/dms/{idb}/messages?q=XWING"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(dm_hits.as_array().unwrap().len(), 0);

        // Device revocation succeeds and blocks re-registering the revoked device_id.
        assert_eq!(
            call(
                &app,
                "DELETE",
                "/api/e2ee/devices/dev-b1",
                Some(&tb),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/e2ee/devices",
                Some(&tb),
                json!({
                    "device_id": "dev-b1",
                    "label": "Bob Laptop",
                    "sign_pubkey": dev_b_sign.public_b64,
                    "xwing_pubkey": dev_b_xw.public_b64,
                    "identity_sig": sig_b,
                }),
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_multipart_raw(
        app: &Router,
        token: &str,
        scope: &str,
        scope_id: &str,
        filename: &str,
        content_type: &str,
        spoiler: bool,
        file_bytes: &[u8],
    ) -> (StatusCode, Value) {
        let boundary = "----tiscordmediatest9988";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"scope\"\r\n\r\n{scope}\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"scope_id\"\r\n\r\n{scope_id}\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"spoiler\"\r\n\r\n{spoiler}\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(file_bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let req = Request::builder()
            .method("POST")
            .uri("/api/uploads")
            .header("authorization", format!("Bearer {token}"))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn autumn_media_pipeline_dedup_exif_range_multi_attachment_and_reaper() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());
        let (ta, _) = register(&app, "media_alice").await;
        let (tb, _) = register(&app, "media_bob").await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "MediaLab"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": g["invite_code"]}),
        )
        .await;
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 1. Decompression bomb (12000x12000 PNG IHDR = 144 MP > 40 MP cap) is rejected with 400.
        let mut bomb_png = Vec::new();
        bomb_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        bomb_png.extend_from_slice(&13u32.to_be_bytes());
        bomb_png.extend_from_slice(b"IHDR");
        bomb_png.extend_from_slice(&12_000u32.to_be_bytes());
        bomb_png.extend_from_slice(&12_000u32.to_be_bytes());
        bomb_png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        let (st_bomb, _) = upload_multipart_raw(
            &app,
            &ta,
            "channel",
            &text,
            "bomb.png",
            "image/png",
            false,
            &bomb_png,
        )
        .await;
        assert_eq!(st_bomb, StatusCode::BAD_REQUEST);

        // 2. JPEG with EXIF Orientation=6 (90° CW) on a 20x10 image -> rotated to 10x20, EXIF stripped, ThumbHash generated!
        let raw_img = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            20,
            10,
            image::Rgb([220, 80, 40]),
        ));
        let mut raw_jpeg = Vec::new();
        raw_img
            .write_to(
                &mut std::io::Cursor::new(&mut raw_jpeg),
                image::ImageFormat::Jpeg,
            )
            .unwrap();
        let mut exif_payload = Vec::new();
        exif_payload.extend_from_slice(b"Exif\0\0");
        exif_payload.extend_from_slice(b"II*\0\x08\0\0\0"); // Little-endian TIFF header
        exif_payload.extend_from_slice(&1u16.to_le_bytes()); // 1 IFD0 entry
        exif_payload.extend_from_slice(&[
            0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
        ]); // Orientation = 6
        exif_payload.extend_from_slice(&0u32.to_le_bytes());
        let app1_len = (exif_payload.len() + 2) as u16;
        let mut jpeg_with_exif = Vec::new();
        jpeg_with_exif.extend_from_slice(&raw_jpeg[..2]); // SOI 0xFF 0xD8
        jpeg_with_exif.extend_from_slice(&[0xFF, 0xE1]);
        jpeg_with_exif.extend_from_slice(&app1_len.to_be_bytes());
        jpeg_with_exif.extend_from_slice(&exif_payload);
        jpeg_with_exif.extend_from_slice(&raw_jpeg[2..]);

        let (st_j1, up_j1) = upload_multipart_raw(
            &app,
            &ta,
            "channel",
            &text,
            "photo.jpg",
            "application/octet-stream",
            true,
            &jpeg_with_exif,
        )
        .await;
        assert_eq!(st_j1, StatusCode::OK, "{up_j1}");
        assert_eq!(up_j1["mime"], "image/jpeg"); // magic-byte detected despite octet-stream header!
        assert_eq!(up_j1["width"], 10);
        assert_eq!(up_j1["height"], 20);
        assert_eq!(up_j1["spoiler"], true);
        assert!(up_j1["thumbhash_b64"].as_str().unwrap().len() >= 20);
        let j1_id = up_j1["id"].as_str().unwrap().to_string();

        // 3. Second user uploading the identical file deduplicates in file_hashes (still 1 row in file_hashes!).
        let (st_j2, up_j2) = upload_multipart_raw(
            &app,
            &tb,
            "channel",
            &text,
            "copy.jpg",
            "image/jpeg",
            false,
            &jpeg_with_exif,
        )
        .await;
        assert_eq!(st_j2, StatusCode::OK);
        let j2_id = up_j2["id"].as_str().unwrap().to_string();
        let hash_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM file_hashes")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(hash_count, 1, "identical uploads must share one CAS entry");

        // 4. Plain text file for deterministic HTTP Range (206 Partial Content & 416) + multi-attachment post.
        let txt_bytes = b"0123456789ABCDEF";
        let (st_t, up_t) = upload_multipart_raw(
            &app,
            &ta,
            "channel",
            &text,
            "notes.txt",
            "text/plain",
            false,
            txt_bytes,
        )
        .await;
        assert_eq!(st_t, StatusCode::OK);
        let t_id = up_t["id"].as_str().unwrap().to_string();

        // Orphan upload that is NEVER attached to a message:
        let (_, up_orphan) = upload_multipart_raw(
            &app,
            &ta,
            "channel",
            &text,
            "orphan.bin",
            "application/octet-stream",
            false,
            b"temporary-unattached-data",
        )
        .await;
        let orphan_id = up_orphan["id"].as_str().unwrap().to_string();

        // Post multi-attachment message with [j1_id, t_id] from Alice, and [j2_id] from Bob.
        let (st_m1, m1) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&ta),
            json!({ "content": "gallery", "attachment_ids": [j1_id, t_id] }),
        )
        .await;
        assert_eq!(st_m1, StatusCode::OK, "{m1}");
        assert_eq!(m1["attachments"].as_array().unwrap().len(), 2);
        assert_eq!(m1["attachment"]["id"], j1_id);
        let m1_id = m1["id"].as_str().unwrap().to_string();

        let (st_m2, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&tb),
            json!({ "content": "dedup copy", "attachment_ids": [j2_id] }),
        )
        .await;
        assert_eq!(st_m2, StatusCode::OK);

        // Verify downloaded JPEG has EXIF completely stripped!
        let dl_j1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/uploads/{j1_id}"))
                    .header("authorization", format!("Bearer {tb}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_j1.status(), StatusCode::OK);
        let dl_j1_bytes = dl_j1.into_body().collect().await.unwrap().to_bytes();
        assert!(
            exif::Reader::new()
                .read_from_container(&mut std::io::Cursor::new(&dl_j1_bytes))
                .is_err(),
            "EXIF container must be stripped from stored JPEG"
        );

        // 5. Verify RFC 9110 Range requests (206 Partial Content: bounded, suffix, open, and 416 unsatisfiable).
        let range_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/uploads/{t_id}"))
                    .header("authorization", format!("Bearer {tb}"))
                    .header("range", "bytes=4-9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(range_res.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            range_res.headers().get("content-range").unwrap(),
            "bytes 4-9/16"
        );
        let slice_bytes = range_res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&slice_bytes[..], b"456789");

        let suffix_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/uploads/{t_id}"))
                    .header("authorization", format!("Bearer {tb}"))
                    .header("range", "bytes=-4")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(suffix_res.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            &suffix_res.into_body().collect().await.unwrap().to_bytes()[..],
            b"CDEF"
        );

        let bad_range = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/uploads/{t_id}"))
                    .header("authorization", format!("Bearer {tb}"))
                    .header("range", "bytes=50-60")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // 6. Deleting Alice's message deletes j1_id & t_id, but keeps shared CAS file alive for Bob's j2_id!
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/channels/{text}/messages/{m1_id}"),
                Some(&ta),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let dl_j2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/uploads/{j2_id}"))
                    .header("authorization", format!("Bearer {tb}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            dl_j2.status(),
            StatusCode::OK,
            "deduplicated CAS file must survive while Bob's attachment still references it"
        );

        // 7. Orphan reaper deletes unattached orphan_id without touching Bob's attached j2_id!
        let reaped = uploads::reap_orphan_uploads_older_than(&state, -10).await;
        assert_eq!(reaped, 1);
        let dl_orphan = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/uploads/{orphan_id}"))
                    .header("authorization", format!("Bearer {ta}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_orphan.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn gateway_backpressure_private_channel_visibility_msgpack_and_nearby() {
        let state = legacy_guild_state().await;
        let hub = state.hub.clone();
        let app = router(state.clone());

        // 1. Bounded Hub backpressure: droppable events shed cleanly; critical overflow evicts stalled sink.
        let mut slow_rx = hub.register_with_capacity("slow_user", 2).await;
        hub.send("slow_user", "message", json!({"n": 1})).await;
        hub.send("slow_user", "message", json!({"n": 2})).await;
        // Buffer (cap=2) is now full. Ephemeral "typing" must be dropped WITHOUT evicting the socket:
        hub.send("slow_user", "typing", json!({"scope": "channel"}))
            .await;
        assert!(hub.is_connected("slow_user").await);
        // Critical "message" #3 overflows stalled socket -> evicts sink cleanly:
        hub.send("slow_user", "message", json!({"n": 3})).await;
        assert!(!hub.is_connected("slow_user").await);
        // Buffered #1 and #2 were still delivered before channel closed:
        assert!(slow_rx.recv().await.is_some());
        assert!(slow_rx.recv().await.is_some());
        assert!(slow_rx.recv().await.is_none());

        // 2. Private channel event isolation + Dynamic Channel Visibility Diffing + MsgPack fanout!
        let (t_owner, id_owner) = register(&app, "gw_owner").await;
        let (t_bob, id_bob) = register(&app, "gw_bob").await;
        reserve_primary(&state).await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name": "Fortress"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_bob),
            json!({"code": g["invite_code"]}),
        )
        .await;

        let (_, roles_list) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/roles"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let everyone_rid = roles_list
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["is_default"] == true)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (_, secret_ch) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_owner),
            json!({"name": "ops-vault", "kind": "text"}),
        )
        .await;
        let secret_cid = secret_ch["id"].as_str().unwrap().to_string();

        // Register JSON socket for Bob and binary MsgPack socket for Owner!
        let mut bob_ws = hub.register(&id_bob).await;
        let (mut owner_mp_ws, _) = hub.register_msgpack_with_status(&id_owner).await;

        // Deny VIEW_CHANNEL (1 << 14 = 16384) to @everyone on #ops-vault -> Bob immediately gets `guild.channel_deleted`!
        let (st_ov, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/channels/{secret_cid}/overrides/{everyone_rid}"),
            Some(&t_owner),
            json!({ "allow_perms": 0, "deny_perms": roles::PERM_VIEW_CHANNEL }),
        )
        .await;
        assert_eq!(st_ov, StatusCode::OK);

        let mut saw_deleted = false;
        while let Ok(raw) = bob_ws.try_recv() {
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["t"] == "guild.channel_deleted" && v["d"]["id"] == secret_cid {
                saw_deleted = true;
            }
        }
        assert!(
            saw_deleted,
            "Bob must receive live guild.channel_deleted when VIEW_CHANNEL is revoked"
        );

        // Owner posts, pins, and reacts inside #ops-vault -> Owner receives binary MsgPack frames, Bob receives NOTHING!
        let (st_pm, secret_msg) = call(
            &app,
            "POST",
            &format!("/api/channels/{secret_cid}/messages"),
            Some(&t_owner),
            json!({"content": "classified launch code"}),
        )
        .await;
        assert_eq!(st_pm, StatusCode::OK);
        let secret_mid = secret_msg["id"].as_str().unwrap().to_string();
        call(
            &app,
            "PUT",
            &format!("/api/channels/{secret_cid}/pins/{secret_mid}"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        call(
            &app,
            "PUT",
            &format!("/api/channels/{secret_cid}/messages/{secret_mid}/reactions"),
            Some(&t_owner),
            json!({"emoji": "🔥"}),
        )
        .await;
        api::handle_client_msg(
            &state,
            &id_owner,
            99,
            &json!({"t": "typing.channel", "d": {"channel_id": secret_cid}}).to_string(),
        )
        .await;

        assert!(
            bob_ws.try_recv().is_err(),
            "Unauthorized member must receive zero WebSocket events from private channel"
        );

        // Verify Owner's MsgPack socket received valid binary MessagePack events!
        let mut saw_mp_msg = false;
        while let Ok(bin) = owner_mp_ws.try_recv() {
            let decoded: Value = rmp_serde::from_slice(&bin).unwrap();
            if decoded["t"] == "message" && decoded["d"]["id"] == secret_mid {
                saw_mp_msg = true;
            }
        }
        assert!(
            saw_mp_msg,
            "MsgPack WebSocket sink must receive binary MessagePack message event"
        );

        // Create an "Ops" role, grant it VIEW_CHANNEL override on #ops-vault, and assign it to Bob -> Bob immediately gets `guild.channel_created`!
        let (_, ops_role) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/roles"),
            Some(&t_owner),
            json!({"name": "Ops", "color": "#5865f2", "permissions": 0}),
        )
        .await;
        let ops_rid = ops_role["id"].as_str().unwrap().to_string();
        call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/channels/{secret_cid}/overrides/{ops_rid}"),
            Some(&t_owner),
            json!({ "allow_perms": roles::PERM_VIEW_CHANNEL, "deny_perms": 0 }),
        )
        .await;
        while bob_ws.try_recv().is_ok() {}

        let (st_assign, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/members/{id_bob}/roles"),
            Some(&t_owner),
            json!({ "role_ids": [ops_rid] }),
        )
        .await;
        assert_eq!(st_assign, StatusCode::OK);

        let mut saw_created = false;
        while let Ok(raw) = bob_ws.try_recv() {
            let v: Value = serde_json::from_str(&raw).unwrap();
            if v["t"] == "guild.channel_created" && v["d"]["id"] == secret_cid {
                saw_created = true;
            }
        }
        assert!(
            saw_created,
            "Bob must receive live guild.channel_created when granted access via role assignment"
        );

        // 3. `nearby` query slices exact messages around target even when posted in the same Unix second!
        let mut posted_ids = Vec::new();
        for idx in 0..9 {
            let (_, m) = call(
                &app,
                "POST",
                &format!("/api/channels/{secret_cid}/messages"),
                Some(&t_owner),
                json!({ "content": format!("item-{idx}") }),
            )
            .await;
            posted_ids.push(m["id"].as_str().unwrap().to_string());
        }
        let anchor_id = &posted_ids[4]; // item-4
        let (st_near, near_slice) = call(
            &app,
            "GET",
            &format!("/api/channels/{secret_cid}/messages?nearby={anchor_id}&limit=5"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        assert_eq!(st_near, StatusCode::OK);
        let contents: Vec<&str> = near_slice
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["content"].as_str().unwrap())
            .collect();
        assert_eq!(
            contents,
            vec!["item-2", "item-3", "item-4", "item-5", "item-6"]
        );
    }

    #[tokio::test]
    async fn unreads_acker_idempotency_and_dfa_mentions() {
        let state = legacy_guild_state().await;
        let hub = state.hub.clone();
        let app = router(state.clone());

        let (t_owner, _id_owner) = register(&app, "unr_owner").await;
        let (t_bob, id_bob) = register(&app, "unr_bob").await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name": "SyncHub"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_bob),
            json!({"code": g["invite_code"]}),
        )
        .await;
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let text = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 1. DFA mention parser: Bob lacks PERM_MENTION_EVERYONE, so real `@everyone` is 403,
        //    BUT `@everyone` inside inline code, fenced codeblocks, or `\@everyone` is ALLOWED!
        let (st_real, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&t_bob),
            json!({"content": "wake up @everyone!"}),
        )
        .await;
        assert_eq!(st_real, StatusCode::FORBIDDEN);

        let (st_code, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{text}/messages"),
            Some(&t_bob),
            json!({"content": "Use `@everyone` or ```\n@here\n``` or \\@everyone safely!"}),
        )
        .await;
        assert_eq!(
            st_code,
            StatusCode::OK,
            "codeblock and escaped @everyone must not trigger 403"
        );

        // 2. Idempotency-Key deduplication: two POSTs with the same Idempotency-Key create only ONE message!
        let send_with_idemp = |key: &str, txt: &str| {
            let app = app.clone();
            let token = t_owner.clone();
            let uri = format!("/api/channels/{text}/messages");
            let body = json!({"content": txt}).to_string();
            let key = key.to_string();
            async move {
                let req = Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header("idempotency-key", key)
                    .body(Body::from(body))
                    .unwrap();
                let res = app.oneshot(req).await.unwrap();
                let st = res.status();
                let b = res.into_body().collect().await.unwrap().to_bytes();
                (st, serde_json::from_slice::<Value>(&b).unwrap())
            }
        };

        let (st1, m_first) = send_with_idemp("retry-uuid-001", "Ping @unr_bob once!").await;
        let (st2, m_retry) = send_with_idemp("retry-uuid-001", "Ping @unr_bob once!").await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(
            m_first["id"], m_retry["id"],
            "Idempotent retry must return identical message ID"
        );

        let (_, hist) = call(
            &app,
            "GET",
            &format!("/api/channels/{text}/messages"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        // Only 2 messages total: Bob's codeblock test + Owner's single deduplicated message!
        assert_eq!(hist.as_array().unwrap().len(), 2);

        // 3. Cross-device Unreads & Mention tracking + Write-Coalescing Acker!
        let (st_unr, unr1) = call(&app, "GET", "/api/unreads", Some(&t_bob), Value::Null).await;
        assert_eq!(st_unr, StatusCode::OK);
        assert_eq!(unr1["channels"][&text]["mentions"], 1);
        assert!(unr1["channels"][&text]["unread"].as_i64().unwrap_or(0) >= 1);

        // Two simultaneous devices of Bob listen on WebSocket; acking on device 1 broadcasts `unread.ack` to device 2!
        let mut bob_dev2 = hub.register(&id_bob).await;
        let (st_ack, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/ack"),
            Some(&t_bob),
            json!({}),
        )
        .await;
        assert_eq!(st_ack, StatusCode::OK);

        let ack_evt: Value = serde_json::from_str(&bob_dev2.recv().await.unwrap()).unwrap();
        assert_eq!(ack_evt["t"], "unread.ack");
        assert_eq!(ack_evt["d"]["scope"], "guild");

        let (_, unr2) = call(&app, "GET", "/api/unreads", Some(&t_bob), Value::Null).await;
        assert!(
            unr2["channels"].get(&text).is_none(),
            "acked channel must disappear from unreads snapshot"
        );

        // Force a timestamp tie at the page boundary. An older ack must keep later mentions.
        let ts = now() + 1;
        for id in ["cursor-a", "cursor-b", "cursor-c"] {
            sqlx::query(
                "INSERT INTO messages(id,channel_id,author_id,content,created_at,mentions_json)
                VALUES(?,?,?,'mention',?,?)",
            )
            .bind(id)
            .bind(&text)
            .bind(&_id_owner)
            .bind(ts)
            .bind(json!([id_bob]).to_string())
            .execute(&state.db)
            .await
            .unwrap();
        }
        let (_, older) = call(
            &app,
            "GET",
            &format!("/api/channels/{text}/messages?before={ts}&before_id=cursor-c&limit=1"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        assert_eq!(older[0]["id"], "cursor-b");
        let (_, newer) = call(
            &app,
            "GET",
            &format!("/api/channels/{text}/messages?after={ts}&after_id=cursor-b"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        assert_eq!(newer[0]["id"], "cursor-c");
        let ack_url = format!("/api/channels/{text}/ack");
        assert_eq!(
            call(
                &app,
                "POST",
                &ack_url,
                Some(&t_bob),
                json!({"message_id":"wrong"})
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        for id in ["cursor-b", "cursor-a"] {
            assert_eq!(
                call(
                    &app,
                    "POST",
                    &ack_url,
                    Some(&t_bob),
                    json!({"message_id":id})
                )
                .await
                .0,
                StatusCode::OK
            );
        }
        sqlx::query("CREATE TRIGGER fail_flush BEFORE UPDATE ON read_states BEGIN SELECT RAISE(FAIL, 'test'); END")
            .execute(&state.db).await.unwrap();
        assert!(state.acker.flush_to_db(&state.db).await.is_err());
        sqlx::query("DROP TRIGGER fail_flush")
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(state.acker.flush_to_db(&state.db).await.unwrap(), 1);
        let (_, snapshot) = call(&app, "GET", "/api/unreads", Some(&t_bob), Value::Null).await;
        assert_eq!(
            snapshot["channels"][&text]["last_read_message_id"],
            "cursor-b"
        );
        assert_eq!(snapshot["channels"][&text]["mentions"], 1);
    }

    #[tokio::test]
    async fn livekit_voice_ingress_webhook_and_text_in_voice() {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};

        let state = legacy_guild_state().await;
        let hub = state.hub.clone();
        let lk_key = state.config.media.default.key.clone();
        let lk_secret = state.config.media.default.secret.clone();
        let app = router(state.clone());

        let (t_alice, id_alice) = register(&app, "vi_alice").await;
        let (t_bob, id_bob) = register(&app, "vi_bob").await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_alice),
            json!({"name": "VoiceIngressGuild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_bob),
            json!({"code": g["invite_code"]}),
        )
        .await;

        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_alice),
            Value::Null,
        )
        .await;
        let voice_id = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "voice")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 1. Text-in-Voice: members can post, list, pin, and open threads directly in a `voice` channel!
        let (st_msg, v_msg) = call(
            &app,
            "POST",
            &format!("/api/channels/{voice_id}/messages"),
            Some(&t_alice),
            json!({"content": "Dropping stream link in voice chat for @vi_bob!"}),
        )
        .await;
        assert_eq!(
            st_msg,
            StatusCode::OK,
            "Text-in-Voice message failed: {v_msg}"
        );
        let v_mid = v_msg["id"].as_str().unwrap().to_string();

        let (st_list, v_hist) = call(
            &app,
            "GET",
            &format!("/api/channels/{voice_id}/messages"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        assert_eq!(st_list, StatusCode::OK);
        assert_eq!(v_hist.as_array().unwrap().len(), 1);

        let (st_pin, _) = call(
            &app,
            "PUT",
            &format!("/api/channels/{voice_id}/pins/{v_mid}"),
            Some(&t_alice),
            Value::Null,
        )
        .await;
        assert_eq!(st_pin, StatusCode::OK);
        let (st_pins, pins) = call(
            &app,
            "GET",
            &format!("/api/channels/{voice_id}/pins"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        assert_eq!(st_pins, StatusCode::OK);
        assert_eq!(pins.as_array().unwrap().len(), 1);

        let (st_thr, thr) = call(
            &app,
            "POST",
            &format!("/api/channels/{voice_id}/messages/{v_mid}/thread"),
            Some(&t_bob),
            json!({"name": "Stream Notes"}),
        )
        .await;
        assert_eq!(st_thr, StatusCode::OK, "Text-in-Voice thread failed: {thr}");

        // Helper to sign and send a real LiveKit Webhook payload.
        let post_lk_webhook = |payload: Value, valid_sig: bool| {
            let app = app.clone();
            let key = lk_key.clone();
            let secret = lk_secret.clone();
            async move {
                let body_str = payload.to_string();
                let mut hasher = Sha256::new();
                hasher.update(if valid_sig {
                    body_str.as_bytes()
                } else {
                    b"tampered"
                });
                let b64_hash = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
                let jwt = livekit_api::access_token::AccessToken::with_api_key(&key, &secret)
                    .with_sha256(&b64_hash)
                    .to_jwt()
                    .unwrap();
                let req = Request::builder()
                    .method("POST")
                    .uri("/api/livekit/webhook")
                    .header("content-type", "application/webhook+json")
                    .header("authorization", jwt)
                    .body(Body::from(body_str))
                    .unwrap();
                let res = app.oneshot(req).await.unwrap();
                let st = res.status();
                let b = res.into_body().collect().await.unwrap().to_bytes();
                (
                    st,
                    serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
                )
            }
        };

        // 2. Forged / tampered signature must be rejected with 401 Unauthorized.
        let (st_bad, _) = post_lk_webhook(
            json!({
                "event": "participant_joined",
                "id": "evt-bad",
                "room": { "sid": "RM_1", "name": format!("voice-{voice_id}") },
                "participant": { "sid": "PA_1", "identity": id_bob }
            }),
            false,
        )
        .await;
        assert_eq!(st_bad, StatusCode::UNAUTHORIZED);

        // 3. Authoritative `participant_joined` & `participant_left` syncs `Hub` voice state!
        let mut ws_alice = hub.register(&id_alice).await;
        let mut ws_bob = hub.register(&id_bob).await;

        let (st_join, _) = post_lk_webhook(
            json!({
                "event": "participant_joined",
                "id": "evt-join-1",
                "room": { "sid": "RM_1", "name": format!("voice-{voice_id}") },
                "participant": { "sid": "PA_1", "identity": id_bob }
            }),
            true,
        )
        .await;
        assert_eq!(st_join, StatusCode::OK);
        let join_evt: Value = serde_json::from_str(&ws_alice.recv().await.unwrap()).unwrap();
        assert_eq!(join_evt["t"], "voice.state");
        assert_eq!(join_evt["d"]["user_id"], id_bob);
        assert_eq!(join_evt["d"]["joined"], true);

        // 4. Oversized >4K video track (`track_published` 7680x4320 8K) is flagged & notifies publisher!
        let _ = ws_bob.try_recv(); // drain Bob's own voice.state
        let (st_trk, trk_res) = post_lk_webhook(
            json!({
                "event": "track_published",
                "id": "evt-trk-8k",
                "room": { "sid": "RM_1", "name": format!("voice-{voice_id}") },
                "participant": { "sid": "PA_1", "identity": id_bob },
                "track": { "sid": "TR_8K", "type": 1, "width": 7680, "height": 4320 }
            }),
            true,
        )
        .await;
        // No SFU is configured in this test. Never report a successful mute.
        assert!(st_trk.is_server_error(), "{trk_res}");
        assert!(ws_bob.try_recv().is_err());

        // Crash / disconnect in SFU fires `participant_left` -> removes ghost voice state!
        let (st_left, _) = post_lk_webhook(
            json!({
                "event": "participant_left",
                "id": "evt-left-1",
                "room": { "sid": "RM_1", "name": format!("voice-{voice_id}") },
                "participant": { "sid": "PA_1", "identity": id_bob }
            }),
            true,
        )
        .await;
        assert_eq!(st_left, StatusCode::OK);
        let left_evt: Value = serde_json::from_str(&ws_alice.recv().await.unwrap()).unwrap();
        assert_eq!(left_evt["t"], "voice.state");
        assert_eq!(left_evt["d"]["user_id"], id_bob);
        assert_eq!(left_evt["d"]["joined"], false);

        // 5. 1-on-1 DM Call finalized via LiveKit `room_finished` webhook + Call Duration summary DM!
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&t_alice),
            json!({"username": "vi_bob"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{id_alice}/accept"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        let (st_c, dm_call) = call(
            &app,
            "POST",
            "/api/calls",
            Some(&t_alice),
            json!({"peer_id": id_bob, "video": false}),
        )
        .await;
        assert_eq!(st_c, StatusCode::OK);
        let call_id = dm_call["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            &format!("/api/calls/{call_id}/respond"),
            Some(&t_bob),
            json!({"accept": true}),
        )
        .await;

        let (st_fin, _) = post_lk_webhook(
            json!({
                "event": "room_finished",
                "id": "evt-call-fin",
                "room": { "sid": "RM_CALL", "name": format!("call-{call_id}") }
            }),
            true,
        )
        .await;
        assert_eq!(st_fin, StatusCode::OK);

        let (_, dm_hist) = call(
            &app,
            "GET",
            &format!("/api/dms/{id_bob}/messages"),
            Some(&t_alice),
            Value::Null,
        )
        .await;
        assert!(
            dm_hist.as_array().unwrap().is_empty(),
            "no server-generated plaintext DM"
        );
    }

    #[tokio::test]
    async fn saved_messages_and_group_dms_lifecycle() {
        let state = test_state().await;
        let app = router(state.clone());

        let (t_alice, id_alice) = register(&app, "gdm_alice").await;
        let (t_bob, id_bob) = register(&app, "gdm_bob").await;
        let (t_carol, id_carol) = register(&app, "gdm_carol").await;
        let (t_stranger, id_stranger) = register(&app, "gdm_stranger").await;

        // 1. Saved Messages: Alice can post, edit, react, and list her own Saved Messages!
        let save_message =
            encrypted_fixture(&state, &id_alice, &e2ee::dm_group(&id_alice, &id_alice)).await;
        let (st_sav, sav_msg) = call(
            &app,
            "POST",
            "/api/saved-messages",
            Some(&t_alice),
            save_message(1),
        )
        .await;
        assert_eq!(
            st_sav,
            StatusCode::OK,
            "Saved message post failed: {sav_msg}"
        );
        let sav_mid = sav_msg["id"].as_str().unwrap().to_string();

        let (st_sav_rx, _) = call(
            &app,
            "PUT",
            &format!("/api/dms/{id_alice}/messages/{sav_mid}/reactions"),
            Some(&t_alice),
            json!({"emoji": "🔖"}),
        )
        .await;
        assert_eq!(st_sav_rx, StatusCode::OK);

        let (st_sav_list, sav_hist) = call(
            &app,
            "GET",
            "/api/saved-messages",
            Some(&t_alice),
            Value::Null,
        )
        .await;
        assert_eq!(st_sav_list, StatusCode::OK);
        assert_eq!(sav_hist.as_array().unwrap().len(), 1);
        assert_eq!(sav_hist[0]["reactions"][0]["emoji"], "🔖");

        // Saved attachment scope is distinct, but the message and all links are DMs.
        for aid in ["saved-a", "saved-b"] {
            sqlx::query("INSERT INTO attachments(id,uploader_id,filename,mime,size,scope,subscope,scope_id,created_at)
                VALUES(?1,?2,'doc.txt','text/plain',5,'dm','saved',?2,?3)")
                .bind(aid).bind(&id_alice).bind(now()).execute(&state.db).await.unwrap();
        }
        let mut save = save_message(2);
        save["attachment_ids"] = json!(["saved-a", "saved-b"]);
        let (one, two) = tokio::join!(
            call(
                &app,
                "POST",
                "/api/saved-messages",
                Some(&t_alice),
                save.clone()
            ),
            call(
                &app,
                "POST",
                "/api/saved-messages",
                Some(&t_alice),
                save.clone()
            )
        );
        assert_ne!(one.0.is_success(), two.0.is_success(), "{one:?} {two:?}");
        let (_, history) = call(
            &app,
            "GET",
            "/api/saved-messages",
            Some(&t_alice),
            Value::Null,
        )
        .await;
        assert_eq!(history.as_array().unwrap().len(), 2);
        assert_eq!(history[1]["attachments"].as_array().unwrap().len(), 2);
        let id = history[1]["id"].as_str().unwrap();
        let uri = format!("/api/dms/{id_alice}/messages/{id}");
        let (_, edited) = call(&app, "PATCH", &uri, Some(&t_alice), save_message(3)).await;
        assert_eq!(edited["attachments"].as_array().unwrap().len(), 2);
        assert_eq!(
            call(&app, "DELETE", &uri, Some(&t_alice), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM attachments WHERE id IN ('saved-a','saved-b')",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(count, 0);

        // 2. Group DMs: Non-friends cannot be added to a Group DM.
        let (st_no_friend, _) = call(
            &app,
            "POST",
            "/api/groups",
            Some(&t_alice),
            json!({"name": "Hackers", "member_ids": [id_stranger]}),
        )
        .await;
        assert_eq!(st_no_friend, StatusCode::FORBIDDEN);
        let _ = t_stranger;

        // Alice becomes friends with Bob & Carol.
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&t_alice),
            json!({"username": "gdm_bob"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{id_alice}/accept"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        call(
            &app,
            "POST",
            "/api/friends",
            Some(&t_alice),
            json!({"username": "gdm_carol"}),
        )
        .await;
        call(
            &app,
            "POST",
            &format!("/api/friends/{id_alice}/accept"),
            Some(&t_carol),
            Value::Null,
        )
        .await;

        let (st_grp, grp) = call(
            &app,
            "POST",
            "/api/groups",
            Some(&t_alice),
            json!({"name": "Math & Rust Squad", "member_ids": [id_bob]}),
        )
        .await;
        assert_eq!(st_grp, StatusCode::OK, "Group create failed: {grp}");
        let grp_id = grp["id"].as_str().unwrap().to_string();
        assert_eq!(grp["members"].as_array().unwrap().len(), 2);

        // Add Carol dynamically -> system event message + 3 members!
        let (st_add, grp2) = call(
            &app,
            "POST",
            &format!("/api/groups/{grp_id}/members"),
            Some(&t_alice),
            json!({"user_id": id_carol}),
        )
        .await;
        assert_eq!(st_add, StatusCode::OK);
        assert_eq!(grp2["members"].as_array().unwrap().len(), 3);

        // Post, react, edit, check cross-device unreads, ack, and issue LiveKit group call token!
        let group_message = encrypted_fixture(&state, &id_bob, &format!("gdm:{grp_id}")).await;
        let (st_gm, gm) = call(
            &app,
            "POST",
            &format!("/api/groups/{grp_id}/messages"),
            Some(&t_bob),
            group_message(1),
        )
        .await;
        assert_eq!(st_gm, StatusCode::OK);
        let gmid = gm["id"].as_str().unwrap().to_string();

        let (_, carol_unr) = call(&app, "GET", "/api/unreads", Some(&t_carol), Value::Null).await;
        assert!(carol_unr["groups"][&grp_id]["unread"].as_i64().unwrap_or(0) >= 1);

        let (st_ack, _) = call(
            &app,
            "POST",
            &format!("/api/groups/{grp_id}/ack"),
            Some(&t_carol),
            json!({}),
        )
        .await;
        assert_eq!(st_ack, StatusCode::OK);
        let (_, carol_unr2) = call(&app, "GET", "/api/unreads", Some(&t_carol), Value::Null).await;
        assert!(carol_unr2["groups"].get(&grp_id).is_none());

        let (st_rx, _) = call(
            &app,
            "PUT",
            &format!("/api/groups/{grp_id}/messages/{gmid}/reactions"),
            Some(&t_carol),
            json!({"emoji": "🔥"}),
        )
        .await;
        assert_eq!(st_rx, StatusCode::OK);

        let (st_tok, call_tok) = call(
            &app,
            "POST",
            &format!("/api/groups/{grp_id}/call-token"),
            Some(&t_carol),
            Value::Null,
        )
        .await;
        assert_eq!(st_tok, StatusCode::OK);
        assert_eq!(call_tok["room"], format!("group-{grp_id}"));

        // Owner leaves -> ownership transfers automatically to remaining member!
        let (st_leave, _) = call(
            &app,
            "DELETE",
            &format!("/api/groups/{grp_id}/members/{id_alice}"),
            Some(&t_alice),
            Value::Null,
        )
        .await;
        assert_eq!(st_leave, StatusCode::OK);
        let (_, grp_after) = call(
            &app,
            "GET",
            &format!("/api/groups/{grp_id}"),
            Some(&t_bob),
            Value::Null,
        )
        .await;
        assert_ne!(grp_after["owner_id"], id_alice);
        assert_eq!(grp_after["members"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn permissions_52bit_webhooks_discord_compat_bots_and_masquerade() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (t_owner, _id_owner) = register(&app, "p6_owner").await;
        let (t_member, _id_member) = register(&app, "p6_member").await;

        // 1. Standard server + Encrypted PQ-E2EE server (to prove Zero-Knowledge isolation!).
        reserve_primary(&state).await;
        let (_, g_std) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name": "OpenHub"}),
        )
        .await;
        let gid_std = g_std["id"].as_str().unwrap().to_string();
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_member),
            json!({"code": g_std["invite_code"]}),
        )
        .await;
        let (_, chans_std) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid_std}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let ch_std = chans_std
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        sqlx::query("DROP TRIGGER fixture_plain")
            .execute(&state.db)
            .await
            .unwrap();
        let (_, g_enc) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name": "ZeroKnowledgeHub", "is_encrypted": true}),
        )
        .await;
        let gid_enc = g_enc["id"].as_str().unwrap().to_string();
        let (_, chans_enc) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid_enc}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let ch_enc = chans_enc
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Zero-Knowledge guarantee: Webhooks MUST be rejected on PQ-E2EE guilds!
        let (st_wh_enc, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{ch_enc}/webhooks"),
            Some(&t_owner),
            json!({"name": "ForbiddenHook"}),
        )
        .await;
        assert_eq!(st_wh_enc, StatusCode::BAD_REQUEST);

        // 2. 52-bit permission bitfield (`1 << 24` MANAGE_WEBHOOKS, `1 << 25` MASQUERADE, plus high bit `1 << 45`)!
        let high_52bit_mask: i64 =
            roles::PERM_SEND_MESSAGES | roles::PERM_MASQUERADE | (1i64 << 45);
        let (st_role, bridge_role) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid_std}/roles"),
            Some(&t_owner),
            json!({"name": "Matrix Bridge", "color": "#0088cc", "permissions": high_52bit_mask}),
        )
        .await;
        assert_eq!(
            st_role,
            StatusCode::OK,
            "52-bit role creation failed: {bridge_role}"
        );
        assert_eq!(
            bridge_role["permissions"].as_i64().unwrap(),
            high_52bit_mask
        );
        let bridge_role_id = bridge_role["id"].as_str().unwrap().to_string();

        // 3. Channel Webhooks: unauthenticated execution with Discord `embeds` AND GitHub `X-GitHub-Event`!
        let (st_wh_forbid, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{ch_std}/webhooks"),
            Some(&t_member),
            json!({"name": "NoPermHook"}),
        )
        .await;
        assert_eq!(st_wh_forbid, StatusCode::FORBIDDEN);

        let (st_wh, wh) = call(
            &app,
            "POST",
            &format!("/api/channels/{ch_std}/webhooks"),
            Some(&t_owner),
            json!({"name": "CI Pipeline", "avatar_url": "https://example.com/ci.png"}),
        )
        .await;
        assert_eq!(st_wh, StatusCode::OK, "Webhook create failed: {wh}");
        let wh_id = wh["id"].as_str().unwrap().to_string();
        let wh_tok = wh["token"].as_str().unwrap().to_string();

        // Wrong webhook secret -> 401
        let (st_wh_bad, _) = call(
            &app,
            "POST",
            &format!("/api/webhooks/{wh_id}/wrong_secret"),
            None,
            json!({"content": "spoof"}),
        )
        .await;
        assert_eq!(st_wh_bad, StatusCode::UNAUTHORIZED);

        // Discord-compatible `embeds` + `username` override!
        let (st_wh_disc, wh_msg1) = call(
            &app,
            "POST",
            &format!("/api/webhooks/{wh_id}/{wh_tok}"),
            None,
            json!({
                "username": "Grafana Alert",
                "embeds": [{
                    "title": "CPU Normal",
                    "url": "https://grafana.example.com/d/1",
                    "description": "All sovereign nodes healthy",
                    "fields": [{"name": "Region", "value": "EU-Central"}]
                }]
            }),
        )
        .await;
        assert_eq!(
            st_wh_disc,
            StatusCode::OK,
            "Discord-compat webhook failed: {wh_msg1}"
        );
        assert_eq!(wh_msg1["author"], "Grafana Alert");
        assert_eq!(wh_msg1["webhook_id"], wh_id);
        assert!(wh_msg1["content"].as_str().unwrap().contains("CPU Normal"));

        // GitHub `X-GitHub-Event: push` payload!
        let gh_req = Request::builder()
            .method("POST")
            .uri(format!("/api/webhooks/{wh_id}/{wh_tok}"))
            .header("content-type", "application/json")
            .header("x-github-event", "push")
            .body(Body::from(
                json!({
                    "ref": "refs/heads/main",
                    "repository": { "full_name": "tiscord/tiscord" },
                    "sender": { "login": "matin", "avatar_url": "https://example.com/m.png" },
                    "commits": [{ "id": "abcdef1234567", "message": "feat: add Stoat architecture upgrades", "url": "https://example.com/c/1" }]
                })
                .to_string(),
            ))
            .unwrap();
        let gh_res = app.clone().oneshot(gh_req).await.unwrap();
        assert_eq!(gh_res.status(), StatusCode::OK);

        // 4. First-class Bot Account (`Authorization: Bot <token>`) + `PERM_MASQUERADE`!
        let (st_bot, bot_created) = call(
            &app,
            "POST",
            "/api/bots",
            Some(&t_owner),
            json!({"username": "tg_bridge_bot", "bio": "Telegram Bridge"}),
        )
        .await;
        assert_eq!(st_bot, StatusCode::OK, "Bot create failed: {bot_created}");
        let bot_id = bot_created["bot"]["id"].as_str().unwrap().to_string();
        let bot_token = bot_created["token"].as_str().unwrap().to_string();

        // Inviting bot to encrypted server is blocked (Zero-Knowledge invariant).
        let (st_inv_enc, _) = call(
            &app,
            "POST",
            &format!("/api/bots/{bot_id}/invite"),
            Some(&t_owner),
            json!({"guild_id": gid_enc}),
        )
        .await;
        assert_eq!(st_inv_enc, StatusCode::BAD_REQUEST);

        // Invite bot to standard server.
        let (st_inv, _) = call(
            &app,
            "POST",
            &format!("/api/bots/{bot_id}/invite"),
            Some(&t_owner),
            json!({"guild_id": gid_std}),
        )
        .await;
        assert_eq!(st_inv, StatusCode::OK);

        let call_as_bot = |tok: &str, method: &str, uri: &str, body: Value| {
            let app = app.clone();
            let tok = tok.to_string();
            let method = method.to_string();
            let uri = uri.to_string();
            async move {
                let req = Request::builder()
                    .method(method.as_str())
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bot {tok}"))
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let res = app.oneshot(req).await.unwrap();
                let st = res.status();
                let b = res.into_body().collect().await.unwrap().to_bytes();
                (
                    st,
                    serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
                )
            }
        };

        // Bot posts normal message -> 200 OK (`author_is_bot == true`).
        let (st_bmsg, bmsg) = call_as_bot(
            &bot_token,
            "POST",
            &format!("/api/channels/{ch_std}/messages"),
            json!({"content": "Hello from Bot SDK!"}),
        )
        .await;
        assert_eq!(st_bmsg, StatusCode::OK, "Bot post failed: {bmsg}");
        assert_eq!(bmsg["author_is_bot"], true);

        // Without `PERM_MASQUERADE`, masquerade attempt is 403 Forbidden!
        let (st_masq_denied, _) = call_as_bot(
            &bot_token,
            "POST",
            &format!("/api/channels/{ch_std}/messages"),
            json!({
                "content": "Spoof attempt",
                "masquerade": { "name": "Alice (Telegram)", "color": "#0088cc" }
            }),
        )
        .await;
        assert_eq!(st_masq_denied, StatusCode::FORBIDDEN);

        // Assign `Matrix Bridge` role (with `PERM_MASQUERADE = 1 << 25`) to bot -> Masquerade succeeds!
        let (st_assign, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid_std}/members/{bot_id}/roles"),
            Some(&t_owner),
            json!({"role_ids": [bridge_role_id]}),
        )
        .await;
        assert_eq!(st_assign, StatusCode::OK);

        let (st_masq_ok, masq_msg) = call_as_bot(
            &bot_token,
            "POST",
            &format!("/api/channels/{ch_std}/messages"),
            json!({
                "content": "Bridged message from Matrix!",
                "masquerade": {
                    "name": "Alice (Matrix)",
                    "avatar": "https://example.com/alice.png",
                    "colour": "#0088cc"
                }
            }),
        )
        .await;
        assert_eq!(
            st_masq_ok,
            StatusCode::OK,
            "Masquerade post failed: {masq_msg}"
        );
        assert_eq!(masq_msg["author"], "Alice (Matrix)");
        assert_eq!(masq_msg["masquerade"]["color"], "#0088cc");

        // Token rotation invalidates previous bot token immediately!
        let (st_rot, rot) = call(
            &app,
            "POST",
            &format!("/api/bots/{bot_id}/regenerate-token"),
            Some(&t_owner),
            json!({}),
        )
        .await;
        assert_eq!(st_rot, StatusCode::OK);
        let new_bot_token = rot["token"].as_str().unwrap();
        let (st_old_tok, _) = call_as_bot(&bot_token, "GET", "/api/me", Value::Null).await;
        assert_eq!(st_old_tok, StatusCode::UNAUTHORIZED);
        let (st_new_tok, me_bot) = call_as_bot(new_bot_token, "GET", "/api/me", Value::Null).await;
        assert_eq!(st_new_tok, StatusCode::OK);
        assert_eq!(me_bot["id"], bot_id);
        let (refresh, _) =
            call_as_bot(new_bot_token, "POST", "/api/auth/refresh", Value::Null).await;
        assert_eq!(refresh, StatusCode::FORBIDDEN);
        let (deleted, _) = call(
            &app,
            "DELETE",
            &format!("/api/bots/{bot_id}"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(deleted, StatusCode::OK);
        let (revoked, _) = call_as_bot(new_bot_token, "GET", "/api/me", Value::Null).await;
        assert_eq!(revoked, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn v040_security_hardening_regression_checks() {
        let state = test_state().await;
        let app = router(state.clone());
        let (t_owner, owner_id) = register(&app, "sec_owner").await;
        let (_t_pol, pol_id) = register(&app, "sec_policy").await;
        let (t_mod, mod_id) = register(&app, "sec_mod").await;
        let (t_mem, mem_id) = register(&app, "sec_mem").await;
        reserve_primary(&state).await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name":"SecGuild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap();
        let code = g["invite_code"].as_str().unwrap();
        let (_, g2) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name":"OtherGuild"}),
        )
        .await;
        let gid2 = g2["id"].as_str().unwrap();

        // 1. Path traversal in guild icon / guild banner / user banner must return 404.
        let secret_file = std::path::Path::new(&state.config.upload_dir).join("secret.txt");
        std::fs::create_dir_all(&state.config.upload_dir).unwrap();
        std::fs::write(&secret_file, b"TOP_SECRET").unwrap();
        for uri in [
            "/api/guilds/..%2Fsecret.txt/icon",
            "/api/guilds/..%2Fsecret.txt/banner",
            "/api/users/..%2Fsecret.txt/banner",
            "/api/users/%2Fetc%2Fpasswd/banner",
        ] {
            let (st, _) = call(&app, "GET", uri, None, Value::Null).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "traversal must fail on {uri}");
        }

        // 2. Joining with invite must NOT leak permanent invite_code to regular members.
        let (st_join, joined) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_mem),
            json!({"code": code}),
        )
        .await;
        assert_eq!(st_join, StatusCode::OK);
        assert_eq!(joined["invite_code"], "");

        // 3. PolicyAdmin cannot transfer or delete the Primary Hub or swap primary_guild_id.
        let owner_panel = admin_login(&app, "sec_owner").await;
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&owner_panel),
                json!({"primary_guild_id": gid})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "POST", "/api/admin/members", Some(&owner_panel), json!({
                "user_id": pol_id, "role": "policy_admin", "reason": "delegate", "password": "password123"
            })).await.0,
            StatusCode::OK
        );
        let pol_panel = admin_login(&app, "sec_policy").await;
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/admin/hub/guilds/{gid}/transfer"),
                Some(&pol_panel),
                json!({
                    "target_user_id": pol_id, "password": "password123"
                })
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/admin/hub/guilds/{gid}"),
                Some(&pol_panel),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                "/api/admin/policy",
                Some(&pol_panel),
                json!({"primary_guild_id": gid2})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 4. Channel override cannot self-escalate permissions the actor does not hold.
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_mod),
            json!({"code": g2["invite_code"]}),
        )
        .await;
        call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_mem),
            json!({"code": g2["invite_code"]}),
        )
        .await;
        let (_, ch_list) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid2}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let cid = ch_list
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let (_, mod_role) = call(&app, "POST", &format!("/api/guilds/{gid2}/roles"), Some(&t_owner), json!({
            "name": "ChMod", "color": "#5865f2", "permissions": roles::PERM_MANAGE_CHANNELS | roles::PERM_VIEW_CHANNEL
        })).await;
        let mod_rid = mod_role["id"].as_str().unwrap();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid2}/members/{mod_id}/roles"),
                Some(&t_owner),
                json!({"role_ids": [mod_rid]})
            )
            .await
            .0,
            StatusCode::OK
        );
        // Self-escalation to MANAGE_WEBHOOKS must be rejected.
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid2}/channels/{cid}/member-overrides/{mod_id}"),
                Some(&t_mod),
                json!({
                    "allow_perms": roles::PERM_MANAGE_WEBHOOKS, "deny_perms": 0
                })
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Granting MANAGE_WEBHOOKS to another member when actor doesn't hold it must also be rejected.
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/guilds/{gid2}/channels/{cid}/member-overrides/{mem_id}"),
                Some(&t_mod),
                json!({
                    "allow_perms": roles::PERM_MANAGE_WEBHOOKS, "deny_perms": 0
                })
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // 5. Password change invalidates old JWT and returns a fresh working JWT.
        let (st_pw, pw_res) = call(
            &app,
            "POST",
            "/api/me/password",
            Some(&t_mem),
            json!({
                "current_password": "password123", "new_password": "new_password123"
            }),
        )
        .await;
        assert_eq!(st_pw, StatusCode::OK);
        let new_mem_tok = pw_res["token"].as_str().expect("fresh token");
        assert_eq!(
            call(&app, "GET", "/api/me", Some(&t_mem), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "GET", "/api/me", Some(new_mem_tok), Value::Null)
                .await
                .0,
            StatusCode::OK
        );

        // 6. Admin endpoints must not return wildcard Access-Control-Allow-Origin.
        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/overview")
            .header("origin", "https://evil.example")
            .header("authorization", format!("Bearer {owner_panel}"))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert!(res.headers().get("access-control-allow-origin").is_none());
        let _ = owner_id;
    }

    #[tokio::test]
    async fn graceful_shutdown_closes_sockets_flushes_acker_and_reports_errors() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (st, reg) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "shutdown_tester", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let token = reg["token"].as_str().unwrap().to_string();
        let uid = reg["user"]["id"].as_str().unwrap().to_string();

        let (st, guild) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&token),
            json!({"name": "Shutdown Guild"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let gid = guild["id"].as_str().unwrap();
        let (st, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&token),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let cid = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (st, msg) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&token),
            json!({"content": "ack me before shutdown"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let mid = msg["id"].as_str().unwrap().to_string();

        // Queue pending ack into AckerBuffer (not yet flushed to SQLite read_states).
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/ack"),
            Some(&token),
            json!({"message_id": mid}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let before: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT last_read_message_id FROM read_states WHERE user_id = ? AND scope = 'channel' AND target_id = ?",
        )
        .bind(&uid)
        .bind(&cid)
        .fetch_optional(&state.db)
        .await
        .unwrap();
        assert!(
            before.is_none(),
            "ack should still be buffered in AckerBuffer before shutdown"
        );

        // Register an active WebSocket sink and start a real listener.
        let mut ws_rx = state.hub.register(&uid).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            serve_with_graceful_shutdown(
                listener,
                srv_state,
                async {
                    let _ = shutdown_rx.await;
                },
                std::time::Duration::from_secs(2),
                std::time::Duration::from_secs(2),
            )
            .await
            .map_err(|e| e.to_string())
        });

        // Trigger shutdown.
        let _ = shutdown_tx.send(());

        // Active WS sink must close promptly.
        let ws_next = tokio::time::timeout(std::time::Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("WS sink did not close on shutdown");
        assert!(
            ws_next.is_none(),
            "WS receiver must observe channel closure"
        );

        // Server must exit cleanly and flush the pending ack.
        let flushed = srv_task
            .await
            .unwrap()
            .expect("graceful shutdown should succeed");
        assert_eq!(flushed, 1);

        // New connections must be rejected once shutdown completes.
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());

        // Pending ack must now be persisted in SQLite.
        let after: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT last_read_message_id FROM read_states WHERE user_id = ? AND scope = 'channel' AND target_id = ?",
        )
        .bind(&uid)
        .bind(&cid)
        .fetch_optional(&state.db)
        .await
        .unwrap();
        assert_eq!(after.and_then(|r| r.0), Some(mid));

        // Verify flush error visibility when DB pool is closed with a pending entry.
        let (st, msg2) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&token),
            json!({"content": "ack error visibility"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let mid2 = msg2["id"].as_str().unwrap();
        let (st, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/ack"),
            Some(&token),
            json!({"message_id": mid2}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        state.db.close().await;
        let err = flush_acker_bounded(&state, std::time::Duration::from_secs(1))
            .await
            .expect_err("flush against closed pool must return visible error");
        assert!(err.contains("failed to flush AckerBuffer"));
    }

    #[tokio::test]
    async fn healthz_and_readyz_reflect_dependency_outage_and_recovery() {
        let state = test_state().await;
        std::fs::create_dir_all(&state.config.upload_dir).unwrap();
        let app = router(state.clone());

        // Healthy: both /healthz and /readyz return 200.
        let (st_h, body_h) = call(&app, "GET", "/healthz", None, Value::Null).await;
        assert_eq!(st_h, StatusCode::OK);
        assert_eq!(body_h["status"], "ok");

        let (st_r, body_r) = call(&app, "GET", "/readyz", None, Value::Null).await;
        assert_eq!(st_r, StatusCode::OK);
        assert_eq!(body_r["status"], "ready");
        assert_eq!(body_r["checks"]["database"], "ok");
        assert_eq!(body_r["checks"]["storage"], "ok");

        // Essential storage outage: /healthz stays 200, /readyz returns 503.
        std::fs::remove_dir_all(&state.config.upload_dir).unwrap();
        let (st_h2, _) = call(&app, "GET", "/healthz", None, Value::Null).await;
        assert_eq!(st_h2, StatusCode::OK);
        let (st_r2, body_r2) = call(&app, "GET", "/readyz", None, Value::Null).await;
        assert_eq!(st_r2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_r2["status"], "not_ready");
        assert_eq!(body_r2["checks"]["storage"], "error");

        // Recovery: recreating storage restores /readyz to 200.
        std::fs::create_dir_all(&state.config.upload_dir).unwrap();
        let (st_r3, body_r3) = call(&app, "GET", "/readyz", None, Value::Null).await;
        assert_eq!(st_r3, StatusCode::OK);
        assert_eq!(body_r3["status"], "ready");

        // Database outage: /healthz stays 200, /readyz returns 503.
        state.db.close().await;
        let (st_h3, _) = call(&app, "GET", "/healthz", None, Value::Null).await;
        assert_eq!(st_h3, StatusCode::OK);
        let (st_r4, body_r4) = call(&app, "GET", "/readyz", None, Value::Null).await;
        assert_eq!(st_r4, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_r4["checks"]["database"], "error");
    }

    #[tokio::test]
    async fn session_logout_and_revocation_isolate_sessions_and_handle_legacy_jwts() {
        let state = test_state().await;
        let app = router(state.clone());

        let (st, reg) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "sess_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok1 = reg["token"].as_str().unwrap().to_string();
        let uid = reg["user"]["id"].as_str().unwrap().to_string();

        let (st, login2) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "sess_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok2 = login2["token"].as_str().unwrap().to_string();

        // Both sessions appear in GET /api/auth/sessions and work on HTTP + WS auth.
        let (st, sessions) =
            call(&app, "GET", "/api/auth/sessions", Some(&tok1), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        let list = sessions.as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().filter(|s| s["is_current"] == true).count(), 1);
        assert!(
            auth::resolve_auth_credential(&state.db, &state.config.jwt_secret, &tok1)
                .await
                .is_some()
        );
        assert!(
            auth::resolve_auth_credential(&state.db, &state.config.jwt_secret, &tok2)
                .await
                .is_some()
        );

        // Logout session 1: tok1 rejected in HTTP & WS, tok2 remains valid.
        let (st, _) = call(&app, "POST", "/api/auth/logout", Some(&tok1), Value::Null).await;
        assert_eq!(st, StatusCode::OK);

        let (st_me1, _) = call(&app, "GET", "/api/me", Some(&tok1), Value::Null).await;
        assert_eq!(st_me1, StatusCode::UNAUTHORIZED);
        assert!(
            auth::resolve_auth_credential(&state.db, &state.config.jwt_secret, &tok1)
                .await
                .is_none()
        );

        let (st_me2, _) = call(&app, "GET", "/api/me", Some(&tok2), Value::Null).await;
        assert_eq!(st_me2, StatusCode::OK);
        assert!(
            auth::resolve_auth_credential(&state.db, &state.config.jwt_secret, &tok2)
                .await
                .is_some()
        );

        // Another user cannot revoke Alice's session 2.
        let (st, bob) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "sess_bob", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let bob_tok = bob["token"].as_str().unwrap().to_string();
        let (_, _, sid2) = auth::verify_token(&state.config.jwt_secret, &tok2).unwrap();
        let sid2 = sid2.unwrap();
        let (st_cross, _) = call(
            &app,
            "DELETE",
            &format!("/api/auth/sessions/{sid2}"),
            Some(&bob_tok),
            Value::Null,
        )
        .await;
        assert_eq!(st_cross, StatusCode::NOT_FOUND);

        // Alice revokes session 2 by ID -> rejected in HTTP & WS.
        let (st_rev, _) = call(
            &app,
            "DELETE",
            &format!("/api/auth/sessions/{sid2}"),
            Some(&tok2),
            Value::Null,
        )
        .await;
        assert_eq!(st_rev, StatusCode::OK);
        let (st_me2_after, _) = call(&app, "GET", "/api/me", Some(&tok2), Value::Null).await;
        assert_eq!(st_me2_after, StatusCode::UNAUTHORIZED);
        assert!(
            auth::resolve_auth_credential(&state.db, &state.config.jwt_secret, &tok2)
                .await
                .is_none()
        );

        // Legacy JWT without sid: works before logout, upgrades on refresh, and is invalidated on logout.
        let legacy = auth::issue_token(&state.config.jwt_secret, &uid, 0).unwrap();
        let (st_leg, _) = call(&app, "GET", "/api/me", Some(&legacy), Value::Null).await;
        assert_eq!(st_leg, StatusCode::OK);
        let (st_ref, refreshed) = call(
            &app,
            "POST",
            "/api/auth/refresh",
            Some(&legacy),
            Value::Null,
        )
        .await;
        assert_eq!(st_ref, StatusCode::OK);
        let (_, _, upgraded_sid) = auth::verify_token(
            &state.config.jwt_secret,
            refreshed["token"].as_str().unwrap(),
        )
        .unwrap();
        assert!(
            upgraded_sid.is_some(),
            "refresh must upgrade legacy JWT to a session-bound JWT"
        );
        let (st_leg_out, _) =
            call(&app, "POST", "/api/auth/logout", Some(&legacy), Value::Null).await;
        assert_eq!(st_leg_out, StatusCode::OK);
        let (st_leg_after, _) = call(&app, "GET", "/api/me", Some(&legacy), Value::Null).await;
        assert_eq!(st_leg_after, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cors_policy_allows_web_and_desktop_and_blocks_unknown_origins() {
        let mut state = test_state().await;
        state.config.cors_origins = vec![
            "https://chat.example.com".into(),
            "tauri://localhost".into(),
            "http://tauri.localhost".into(),
        ];
        let app = router(state);

        // Allowed web origin: normal GET + OPTIONS preflight
        let req_web = Request::builder()
            .method("GET")
            .uri("/api/node/info")
            .header("origin", "https://chat.example.com")
            .body(Body::empty())
            .unwrap();
        let res_web = app.clone().oneshot(req_web).await.unwrap();
        assert_eq!(res_web.status(), StatusCode::OK);
        assert_eq!(
            res_web
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://chat.example.com")
        );

        let pre_web = Request::builder()
            .method("OPTIONS")
            .uri("/api/auth/login")
            .header("origin", "https://chat.example.com")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "content-type,authorization",
            )
            .body(Body::empty())
            .unwrap();
        let res_pre_web = app.clone().oneshot(pre_web).await.unwrap();
        assert_eq!(
            res_pre_web
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://chat.example.com")
        );

        // Allowed desktop Tauri origins: normal GET + OPTIONS preflight
        for desktop_origin in ["tauri://localhost", "http://tauri.localhost"] {
            let req_desk = Request::builder()
                .method("GET")
                .uri("/api/node/info")
                .header("origin", desktop_origin)
                .body(Body::empty())
                .unwrap();
            let res_desk = app.clone().oneshot(req_desk).await.unwrap();
            assert_eq!(
                res_desk
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some(desktop_origin)
            );
        }

        // Disallowed origin: neither GET nor OPTIONS preflight gets Access-Control-Allow-Origin
        let req_evil = Request::builder()
            .method("GET")
            .uri("/api/node/info")
            .header("origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let res_evil = app.clone().oneshot(req_evil).await.unwrap();
        assert!(
            res_evil
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        let pre_evil = Request::builder()
            .method("OPTIONS")
            .uri("/api/auth/login")
            .header("origin", "https://evil.example")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap();
        let res_pre_evil = app.clone().oneshot(pre_evil).await.unwrap();
        assert!(
            res_pre_evil
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );
    }

    #[tokio::test]
    async fn security_headers_include_csp_permissions_policy_and_nosniff() {
        let state = test_state().await;
        let app = router(state);

        let req = Request::builder()
            .method("GET")
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let pp = res
            .headers()
            .get("permissions-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(pp.contains("camera=(self)"));
        assert!(pp.contains("microphone=(self)"));
        assert!(pp.contains("display-capture=(self)"));
        let csp = res
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("connect-src 'self' https: http: wss: ws:"));
        assert!(csp.contains("object-src 'none'"));
        assert!(!csp.contains("connect-src *"));
    }

    #[tokio::test]
    async fn e2ee_device_revocation_persists_and_blocks_other_users() {
        let state = test_state().await;
        let challenge_host = state.config.key_origins[0].clone();
        let app = router(state);

        // Key-auth login for Alice (creates account with linked master identity).
        let master_a = tiscord_crypto::generate_identity_keypair().unwrap();
        let (st_ch, ch) = call(
            &app,
            "POST",
            "/api/auth/key/challenge",
            None,
            json!({"identity_pubkey": master_a.public_b64, "host": challenge_host}),
        )
        .await;
        assert_eq!(st_ch, StatusCode::OK);
        let ch_msg = tiscord_crypto::auth_challenge_message(
            ch["node_id"].as_str().unwrap(),
            ch["host"].as_str().unwrap(),
            ch["nonce"].as_str().unwrap(),
            ch["expires_at"].as_i64().unwrap(),
        );
        let ch_sig = tiscord_crypto::ed25519_sign(&master_a.secret_b64, ch_msg.as_bytes()).unwrap();
        let (st_a, a) = call(
            &app,
            "POST",
            "/api/auth/key/verify",
            None,
            json!({
                "identity_pubkey": master_a.public_b64,
                "nonce": ch["nonce"],
                "signature": ch_sig,
                "preferred_username": "e2ee_alice",
            }),
        )
        .await;
        assert_eq!(st_a, StatusCode::OK, "key verify failed: {a}");
        let tok_a = a["token"].as_str().unwrap().to_string();
        let uid_a = a["user"]["id"].as_str().unwrap().to_string();

        let (st, b) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "e2ee_bob", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok_b = b["token"].as_str().unwrap().to_string();

        let dev_sign = tiscord_crypto::generate_identity_keypair().unwrap();
        let dev_xw = tiscord_crypto::generate_xwing_keypair().unwrap();
        let bind_msg = tiscord_crypto::device_binding_message(
            &uid_a,
            "dev-alice-1",
            &dev_sign.public_b64,
            &dev_xw.public_b64,
        );
        let bind_sig =
            tiscord_crypto::ed25519_sign(&master_a.secret_b64, bind_msg.as_bytes()).unwrap();
        let (st_reg, dev) = call(
            &app,
            "POST",
            "/api/e2ee/devices",
            Some(&tok_a),
            json!({
                "device_id": "dev-alice-1",
                "label": "Alice Laptop",
                "sign_pubkey": dev_sign.public_b64,
                "xwing_pubkey": dev_xw.public_b64,
                "identity_sig": bind_sig,
            }),
        )
        .await;
        assert_eq!(st_reg, StatusCode::OK, "device register failed: {dev}");
        let did = dev["id"].as_str().unwrap().to_string();

        // Bob cannot revoke Alice's device.
        let (st_bob, _) = call(
            &app,
            "DELETE",
            &format!("/api/e2ee/devices/{did}"),
            Some(&tok_b),
            Value::Null,
        )
        .await;
        assert_eq!(st_bob, StatusCode::NOT_FOUND);

        // Alice still sees the device active.
        let (st_list1, list1) =
            call(&app, "GET", "/api/e2ee/devices", Some(&tok_a), Value::Null).await;
        assert_eq!(st_list1, StatusCode::OK);
        assert!(
            list1
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["id"] == did && d["revoked_at"].is_null())
        );

        // Alice revokes her device -> persists on reload.
        let (st_del, _) = call(
            &app,
            "DELETE",
            &format!("/api/e2ee/devices/{did}"),
            Some(&tok_a),
            Value::Null,
        )
        .await;
        assert_eq!(st_del, StatusCode::OK);
        let (st_list2, list2) =
            call(&app, "GET", "/api/e2ee/devices", Some(&tok_a), Value::Null).await;
        assert_eq!(st_list2, StatusCode::OK);
        assert!(
            list2
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["id"] == did && !d["revoked_at"].is_null())
        );
    }

    #[tokio::test]
    async fn observability_request_id_prometheus_metrics_openapi_and_otel_resilience() {
        let mut state = test_state().await;
        // Point OTel collector to an unreachable local port so we verify outage resilience.
        state.obs = state
            .obs
            .with_otel_endpoint(Some("http://127.0.0.1:1".into()));
        let app = router(state);

        // S03 + S05: Failing request carries X-Request-Id and machine-readable error code.
        let req_unauth = Request::builder()
            .method("GET")
            .uri("/api/v1/me")
            .header("x-request-id", "req-trace-42")
            .body(Body::empty())
            .unwrap();
        let res_unauth = app.clone().oneshot(req_unauth).await.unwrap();
        assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res_unauth
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok()),
            Some("req-trace-42")
        );
        let err_bytes = res_unauth.into_body().collect().await.unwrap().to_bytes();
        let err_json: Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_json["code"], "UNAUTHORIZED");
        assert!(err_json["error"].is_string());

        // S05: OpenAPI JSON + Swagger HTML + /api/v1/node/info match contract.
        let (st_v1, v1_info) = call(&app, "GET", "/api/v1/node/info", None, Value::Null).await;
        assert_eq!(st_v1, StatusCode::OK);
        assert!(v1_info["node_id"].is_string());

        let (st_oa, oa) = call(&app, "GET", "/api/v1/openapi.json", None, Value::Null).await;
        assert_eq!(st_oa, StatusCode::OK);
        assert_eq!(oa["openapi"], "3.1.0");
        assert!(oa["paths"]["/me"].is_object());

        let req_docs = Request::builder()
            .method("GET")
            .uri("/api/v1/docs")
            .body(Body::empty())
            .unwrap();
        let res_docs = app.clone().oneshot(req_docs).await.unwrap();
        assert_eq!(res_docs.status(), StatusCode::OK);
        let script = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/docs/app.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(script.status(), StatusCode::OK);
        assert_eq!(
            script.headers()["content-type"],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(script.headers()["x-content-type-options"], "nosniff");

        // S04: /metrics returns Prometheus text format containing our recorded sample request.
        let req_metrics = Request::builder()
            .method("GET")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        let res_metrics = app.clone().oneshot(req_metrics).await.unwrap();
        assert_eq!(res_metrics.status(), StatusCode::OK);
        let body = String::from_utf8(
            res_metrics
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("tiscord_http_requests_total"));
        assert!(body.contains("path=\"/api/v1/me\",status=\"401\""));
    }

    #[tokio::test]
    async fn account_export_is_scoped_and_deletion_invalidates_all_sessions() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (st, b) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "export_bob", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok_b = b["token"].as_str().unwrap().to_string();

        let (st, a) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "export_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok_a = a["token"].as_str().unwrap().to_string();
        let uid_a = a["user"]["id"].as_str().unwrap().to_string();

        // Bob (instance owner) creates two guilds, invites Alice, transfers one to Alice, and Alice sends messages in both.
        reserve_primary(&state).await;
        let (st_g, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&tok_b),
            json!({"name": "Alice Guild"}),
        )
        .await;
        assert_eq!(st_g, StatusCode::OK);
        let gid_a = g["id"].as_str().unwrap().to_string();
        let inv_a = g["invite_code"].as_str().unwrap().to_string();
        let (st_ja, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tok_a),
            json!({"code": inv_a}),
        )
        .await;
        assert_eq!(st_ja, StatusCode::OK);
        let (st_xfer_a, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid_a}/transfer"),
            Some(&tok_b),
            json!({"target_user_id": uid_a, "password": "password123"}),
        )
        .await;
        assert_eq!(st_xfer_a, StatusCode::OK);
        let (_, g_chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid_a}/channels"),
            Some(&tok_a),
            Value::Null,
        )
        .await;
        let cid_a = g_chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st_msg, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid_a}/messages"),
            Some(&tok_a),
            json!({"content": "hello before deletion"}),
        )
        .await;
        assert_eq!(st_msg, StatusCode::OK);

        // Export is strictly scoped to Alice and omits password hashes.
        let (st_exp, exp) = call(&app, "GET", "/api/v1/me/export", Some(&tok_a), Value::Null).await;
        assert_eq!(st_exp, StatusCode::OK);
        assert_eq!(exp["user"]["username"], "export_alice");
        assert!(exp["user"].get("password_hash").is_none());
        assert!(
            exp["retention_notes"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        // Deletion rejects mismatched username, wrong password, or active guild ownership.
        let (st_bad_u, _) = call(
            &app,
            "DELETE",
            "/api/v1/me",
            Some(&tok_a),
            json!({"confirm_username": "wrong_name", "current_password": "password123"}),
        )
        .await;
        assert_eq!(st_bad_u, StatusCode::BAD_REQUEST);

        let (st_bad_p, _) = call(
            &app,
            "DELETE",
            "/api/v1/me",
            Some(&tok_a),
            json!({"confirm_username": "export_alice", "current_password": "wrongpassword"}),
        )
        .await;
        assert_eq!(st_bad_p, StatusCode::UNAUTHORIZED);

        let (st_owns_guild, _) = call(
            &app,
            "DELETE",
            "/api/v1/me",
            Some(&tok_a),
            json!({"confirm_username": "export_alice", "current_password": "password123"}),
        )
        .await;
        assert_eq!(st_owns_guild, StatusCode::CONFLICT);

        // Bob creates a second guild where Alice joins and posts a message, then Alice deletes her own guild.
        let (st_g2, g_b) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&tok_b),
            json!({"name": "Bob Guild"}),
        )
        .await;
        assert_eq!(st_g2, StatusCode::OK);
        let gid_b = g_b["id"].as_str().unwrap().to_string();
        let inv_b = g_b["invite_code"].as_str().unwrap().to_string();
        let (st_join_b, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tok_a),
            json!({"code": inv_b}),
        )
        .await;
        assert_eq!(st_join_b, StatusCode::OK);
        let (_, gb_chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid_b}/channels"),
            Some(&tok_b),
            Value::Null,
        )
        .await;
        let cid_b = gb_chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st_msg_b, _) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid_b}/messages"),
            Some(&tok_a),
            json!({"content": "alice message in bob guild"}),
        )
        .await;
        assert_eq!(st_msg_b, StatusCode::OK);
        let (st_del_g, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid_a}"),
            Some(&tok_a),
            Value::Null,
        )
        .await;
        assert_eq!(st_del_g, StatusCode::OK);

        // Register a WS sink for Alice, then delete with valid confirmation (even with authored messages in Bob's guild).
        let mut ws_rx = state.hub.register(&uid_a).await;
        let (st_del, del_body) = call(
            &app,
            "DELETE",
            "/api/v1/me",
            Some(&tok_a),
            json!({"confirm_username": "export_alice", "current_password": "password123"}),
        )
        .await;
        assert_eq!(st_del, StatusCode::OK, "delete failed: {del_body}");
        assert_eq!(del_body["deleted"], true);

        // Alice's token is immediately rejected on HTTP & WS, and her WS sink closed.
        let (st_me_after, _) = call(&app, "GET", "/api/me", Some(&tok_a), Value::Null).await;
        assert_eq!(st_me_after, StatusCode::UNAUTHORIZED);
        assert!(
            auth::resolve_auth_credential(&state.db, &state.config.jwt_secret, &tok_a)
                .await
                .is_none()
        );
        assert!(ws_rx.recv().await.is_none());

        // Bob's account is completely unaffected.
        let (st_bob, _) = call(&app, "GET", "/api/me", Some(&tok_b), Value::Null).await;
        assert_eq!(st_bob, StatusCode::OK);
    }

    #[tokio::test]
    async fn ws_resume_replays_in_order_handles_expiry_and_enforces_revoked_permissions() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (st, owner) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "ws_owner", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let t_owner = owner["token"].as_str().unwrap().to_string();

        let (st, member) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "ws_member", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let t_member = member["token"].as_str().unwrap().to_string();
        let uid_member = member["user"]["id"].as_str().unwrap().to_string();
        reserve_primary(&state).await;

        let (st, guild) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name": "Resume Guild"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let gid = guild["id"].as_str().unwrap().to_string();
        let invite = guild["invite_code"].as_str().unwrap().to_string();
        let (st, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_member),
            json!({"code": invite}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let cid = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (sid, start_seq) = state.hub.session_info(&uid_member).await;
        // Emit two ordered events while member is disconnected.
        state
            .hub
            .send(
                &uid_member,
                "message.new",
                json!({"guild_id": gid, "channel_id": cid, "content": "one"}),
            )
            .await;
        state
            .hub
            .send(
                &uid_member,
                "message.new",
                json!({"guild_id": gid, "channel_id": cid, "content": "two"}),
            )
            .await;

        // Resume from start_seq -> receives both in order with no duplicates.
        let (missed, latest) = state
            .hub
            .resume_events(&uid_member, &sid, start_seq)
            .await
            .expect("resume should succeed");
        assert_eq!(missed.len(), 2);
        assert!(missed[0].seq < missed[1].seq);
        assert!(missed[0].json.contains("\"one\""));
        assert!(missed[1].json.contains("\"two\""));

        // Resuming again from `latest` produces 0 duplicates.
        let (none_missed, _) = state
            .hub
            .resume_events(&uid_member, &sid, latest)
            .await
            .expect("empty resume should succeed");
        assert!(none_missed.is_empty());

        // Kick member -> permission filter drops guild/channel events on resume!
        let (st_kick, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/members/{uid_member}"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(st_kick, StatusCode::OK);
        let filtered = api::filter_resumed_events(&state, &uid_member, missed).await;
        assert!(
            filtered.is_empty(),
            "revoked guild/channel permissions must filter out replayed events"
        );

        // Expired buffer forces full sync (`None`).
        state.hub.expire_replay_for_test(&uid_member).await;
        assert!(
            state
                .hub
                .resume_events(&uid_member, &sid, start_seq)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn fts5_search_indexes_persian_english_edits_deletes_and_excludes_encrypted() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (st, reg) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "fts_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok = reg["token"].as_str().unwrap().to_string();

        let (st, bob) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "fts_outsider", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok_bob = bob["token"].as_str().unwrap().to_string();

        let (st, guild) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&tok),
            json!({"name": "FTS Guild"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let gid = guild["id"].as_str().unwrap();
        let (st, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let cid = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Create Persian + English messages.
        let (st, m_fa) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&tok),
            json!({"content": "سلام دنیا جستجوی فارسی"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let m_fa_id = m_fa["id"].as_str().unwrap().to_string();

        let (st, m_en) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&tok),
            json!({"content": "sovereign rust search engine"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let m_en_id = m_en["id"].as_str().unwrap().to_string();

        // Persian & English FTS5 hits.
        let (st, hits_fa) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=%D9%81%D8%A7%D8%B1%D8%B3%DB%8C"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hits_fa.as_array().unwrap().len(), 1);
        assert_eq!(hits_fa[0]["id"], m_fa_id);

        let (st, hits_en) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=sovereign"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hits_en.as_array().unwrap().len(), 1);
        assert_eq!(hits_en[0]["id"], m_en_id);

        // Non-contiguous multi-word FTS5 query matches both Persian and English.
        let (st_multi_en, hits_multi_en) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=sovereign%20engine"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st_multi_en, StatusCode::OK);
        assert_eq!(hits_multi_en.as_array().unwrap().len(), 1);
        assert_eq!(hits_multi_en[0]["id"], m_en_id);

        // Unauthorized outsider cannot search channel.
        let (st_unauth, _) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=sovereign"),
            Some(&tok_bob),
            Value::Null,
        )
        .await;
        assert_eq!(st_unauth, StatusCode::FORBIDDEN);

        // Edit updates FTS5 index (old word gone, new word found).
        let (st, _) = call(
            &app,
            "PATCH",
            &format!("/api/channels/{cid}/messages/{m_en_id}"),
            Some(&tok),
            json!({"content": "updated quantum messenger"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, old_hits) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=sovereign"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(old_hits.as_array().unwrap().is_empty());
        let (st, new_hits) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=quantum"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(new_hits.as_array().unwrap().len(), 1);

        // Delete removes from FTS5 index.
        let (st, _) = call(
            &app,
            "DELETE",
            &format!("/api/channels/{cid}/messages/{m_en_id}"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, after_del) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/messages?q=quantum"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(after_del.as_array().unwrap().is_empty());

        // Encrypted guild rejects server-side search.
        sqlx::query("DROP TRIGGER fixture_plain")
            .execute(&state.db)
            .await
            .unwrap();
        let (st, enc_g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&tok),
            json!({"name": "Secret Guild", "is_encrypted": true}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let egid = enc_g["id"].as_str().unwrap();
        let (st, echans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{egid}/channels"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let ecid = echans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let (st_enc_search, _) = call(
            &app,
            "GET",
            &format!("/api/channels/{ecid}/messages?q=secret"),
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st_enc_search, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn user_totp_2fa_enrollment_login_replay_recovery_and_disable() {
        let state = test_state().await;
        let app = router(state);

        let (st, reg) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "totp_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok = reg["token"].as_str().unwrap().to_string();

        // Setup 2FA -> returns secret & otpauth URI.
        let (st, setup) = call(&app, "POST", "/api/auth/2fa/setup", Some(&tok), Value::Null).await;
        assert_eq!(st, StatusCode::OK);
        let secret_b32 = setup["secret"].as_str().unwrap().to_string();
        let secret_bytes = user_totp::base32_decode(&secret_b32).unwrap();
        let step_now = now() / 30;
        let code_now = user_totp::totp_at_step(&secret_bytes, step_now);

        // Invalid code fails enable.
        let (st_bad, _) = call(
            &app,
            "POST",
            "/api/auth/2fa/verify",
            Some(&tok),
            json!({"code": "000000"}),
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);

        // Valid code enables 2FA and returns 8 single-use recovery codes.
        let (st_en, en) = call(
            &app,
            "POST",
            "/api/auth/2fa/verify",
            Some(&tok),
            json!({"code": code_now}),
        )
        .await;
        assert_eq!(st_en, StatusCode::OK);
        assert_eq!(en["enabled"], true);
        let recovery_codes: Vec<String> = en["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(recovery_codes.len(), 8);

        // Calling /auth/2fa/setup again while 2FA is enabled must fail with 409 and NOT disable 2FA.
        let (st_re_setup, _) =
            call(&app, "POST", "/api/auth/2fa/setup", Some(&tok), Value::Null).await;
        assert_eq!(st_re_setup, StatusCode::CONFLICT);

        // Login without TOTP code is blocked (403).
        let (st_no_code, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "totp_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st_no_code, StatusCode::FORBIDDEN);

        // Replaying the already-consumed TOTP code is rejected (401).
        let (st_replay, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "totp_alice", "password": "password123", "totp_code": code_now}),
        )
        .await;
        assert_eq!(st_replay, StatusCode::UNAUTHORIZED);

        // Single-use recovery code works once, then replay is rejected.
        let (st_rec1, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "totp_alice", "password": "password123", "recovery_code": recovery_codes[0]}),
        )
        .await;
        assert_eq!(st_rec1, StatusCode::OK);

        let (st_rec2, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "totp_alice", "password": "password123", "recovery_code": recovery_codes[0]}),
        )
        .await;
        assert_eq!(st_rec2, StatusCode::UNAUTHORIZED);

        // Disable 2FA using another recovery code + current password.
        let (st_dis, dis) = call(
            &app,
            "POST",
            "/api/auth/2fa/disable",
            Some(&tok),
            json!({"current_password": "password123", "recovery_code": recovery_codes[1]}),
        )
        .await;
        assert_eq!(st_dis, StatusCode::OK);
        assert_eq!(dis["enabled"], false);

        // Login succeeds with password alone after 2FA is disabled.
        let (st_after, _) = call(
            &app,
            "POST",
            "/api/auth/login",
            None,
            json!({"username": "totp_alice", "password": "password123"}),
        )
        .await;
        assert_eq!(st_after, StatusCode::OK);
    }

    #[tokio::test]
    async fn p2_polls_bookmarks_edit_history_and_dm_privacy() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (_, a) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "p2_alice", "password": "password123"}),
        )
        .await;
        let ta = a["token"].as_str().unwrap().to_string();
        let uid_a = a["user"]["id"].as_str().unwrap().to_string();

        let (_, b) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "p2_bob", "password": "password123"}),
        )
        .await;
        let tb = b["token"].as_str().unwrap().to_string();
        let uid_b = b["user"]["id"].as_str().unwrap().to_string();
        reserve_primary(&state).await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "P2 Guild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let inv = g["invite_code"].as_str().unwrap().to_string();
        let (st_j, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": inv}),
        )
        .await;
        assert_eq!(st_j, StatusCode::OK);
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let cid = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // C03: Polls — create, vote by 2 users, count, close, reject vote after close.
        let (st_p, poll) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/polls"),
            Some(&ta),
            json!({"question": "Next feature?", "options": ["Polls", "Themes"]}),
        )
        .await;
        assert_eq!(st_p, StatusCode::OK);
        let pid = poll["id"].as_str().unwrap();
        let (st_v1, v1) = call(
            &app,
            "POST",
            &format!("/api/polls/{pid}/vote"),
            Some(&ta),
            json!({"option_idx": 0}),
        )
        .await;
        assert_eq!(st_v1, StatusCode::OK);
        assert_eq!(v1["counts"], json!([1, 0]));
        let (st_v2, v2) = call(
            &app,
            "POST",
            &format!("/api/polls/{pid}/vote"),
            Some(&tb),
            json!({"option_idx": 1}),
        )
        .await;
        assert_eq!(st_v2, StatusCode::OK);
        assert_eq!(v2["counts"], json!([1, 1]));
        let (st_cl, _) = call(
            &app,
            "POST",
            &format!("/api/polls/{pid}/close"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st_cl, StatusCode::OK);
        let (st_after_cl, _) = call(
            &app,
            "POST",
            &format!("/api/polls/{pid}/vote"),
            Some(&tb),
            json!({"option_idx": 0}),
        )
        .await;
        assert_eq!(st_after_cl, StatusCode::CONFLICT);

        // C06: Message edit history — ordered versions, authorized-only.
        let (_, msg) = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&ta),
            json!({"content": "v1"}),
        )
        .await;
        let mid = msg["id"].as_str().unwrap().to_string();
        let (st_e1, _) = call(
            &app,
            "PATCH",
            &format!("/api/channels/{cid}/messages/{mid}"),
            Some(&ta),
            json!({"content": "v2"}),
        )
        .await;
        assert_eq!(st_e1, StatusCode::OK);
        let (st_e2, _) = call(
            &app,
            "PATCH",
            &format!("/api/channels/{cid}/messages/{mid}"),
            Some(&ta),
            json!({"content": "v3"}),
        )
        .await;
        assert_eq!(st_e2, StatusCode::OK);
        let (st_hist, hist) = call(
            &app,
            "GET",
            &format!("/api/messages/{mid}/edits"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st_hist, StatusCode::OK);
        let h_arr = hist.as_array().unwrap();
        assert_eq!(h_arr.len(), 2);
        assert_eq!(h_arr[0]["content"], "v1");
        assert_eq!(h_arr[1]["content"], "v2");

        // C04: Bookmarks — add, list, and hide content once channel/guild access is revoked!
        let (st_bm, _) = call(
            &app,
            "PUT",
            &format!("/api/bookmarks/{mid}"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st_bm, StatusCode::OK);
        let (st_bms, bms) = call(&app, "GET", "/api/bookmarks", Some(&tb), Value::Null).await;
        assert_eq!(st_bms, StatusCode::OK);
        assert_eq!(bms.as_array().unwrap().len(), 1);

        // B06: DM privacy for mutual guild non-friends + block precedence.
        // Default allows mutual guild non-friend DM.
        let (st_dm1, _) = call(
            &app,
            "POST",
            &format!("/api/dms/{uid_a}/messages"),
            Some(&tb),
            json!({"content": "hi from guild"}),
        )
        .await;
        assert_eq!(st_dm1, StatusCode::BAD_REQUEST); // Authorized, but plaintext is rejected.
        // Alice disables non-friend guild DMs -> rejected.
        let (st_pr, _) = call(
            &app,
            "PUT",
            "/api/me/privacy",
            Some(&ta),
            json!({"allow_guild_non_friend_dms": false}),
        )
        .await;
        assert_eq!(st_pr, StatusCode::OK);
        let (st_dm2, _) = call(
            &app,
            "POST",
            &format!("/api/dms/{uid_a}/messages"),
            Some(&tb),
            json!({"content": "blocked by privacy"}),
        )
        .await;
        assert_eq!(st_dm2, StatusCode::FORBIDDEN);
        // Re-enable privacy, then block Bob -> block still takes precedence!
        let _ = call(
            &app,
            "PUT",
            "/api/me/privacy",
            Some(&ta),
            json!({"allow_guild_non_friend_dms": true}),
        )
        .await;
        let _ = call(
            &app,
            "POST",
            &format!("/api/blocks/{uid_b}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let (st_dm3, _) = call(
            &app,
            "POST",
            &format!("/api/dms/{uid_a}/messages"),
            Some(&tb),
            json!({"content": "blocked"}),
        )
        .await;
        assert_eq!(st_dm3, StatusCode::FORBIDDEN);

        // Kick Bob from guild -> bookmark must NO LONGER reveal message content, edit history returns 403!
        let (st_k, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/members/{uid_b}"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st_k, StatusCode::OK);
        let (st_bms2, bms2) = call(&app, "GET", "/api/bookmarks", Some(&tb), Value::Null).await;
        assert_eq!(st_bms2, StatusCode::OK);
        assert!(
            bms2.as_array().unwrap().is_empty(),
            "revoked access must hide bookmarked content"
        );
        let (st_hist2, _) = call(
            &app,
            "GET",
            &format!("/api/messages/{mid}/edits"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st_hist2, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn passkey_lifecycle_replay_expiry_and_revocation() {
        let state = test_state().await;
        let app = router(state.clone());

        let (_, reg) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "pk_alice", "password": "password123"}),
        )
        .await;
        let tok = reg["token"].as_str().unwrap().to_string();
        let kp = tiscord_crypto::generate_identity_keypair().unwrap();

        // 1. Register passkey with valid challenge.
        let (st, opts) = call(
            &app,
            "POST",
            "/api/auth/passkey/register/options",
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let ch = opts["challenge"].as_str().unwrap().to_string();
        let sig = tiscord_crypto::ed25519_sign(
            &kp.secret_b64,
            passkey::passkey_challenge_payload("register", &ch, "cred-1").as_bytes(),
        )
        .unwrap();
        let (st_rv, _) = call(
            &app,
            "POST",
            "/api/auth/passkey/register/verify",
            Some(&tok),
            json!({"challenge": ch, "credential_id": "cred-1", "public_key_b64": kp.public_b64, "signature_b64": sig, "label": "YubiKey"}),
        )
        .await;
        assert_eq!(st_rv, StatusCode::OK);

        // Replaying the same registration challenge must fail (401).
        let (st_rep, _) = call(
            &app,
            "POST",
            "/api/auth/passkey/register/verify",
            Some(&tok),
            json!({"challenge": ch, "credential_id": "cred-2", "public_key_b64": kp.public_b64, "signature_b64": sig}),
        )
        .await;
        assert_eq!(st_rep, StatusCode::UNAUTHORIZED);

        // 2. Expired login challenge must fail (401).
        let (_, lopt_exp) = call(
            &app,
            "POST",
            "/api/auth/passkey/login/options",
            None,
            Value::Null,
        )
        .await;
        let exp_ch = lopt_exp["challenge"].as_str().unwrap().to_string();
        state.passkey_challenges.expire_for_test(&exp_ch);
        let exp_sig = tiscord_crypto::ed25519_sign(
            &kp.secret_b64,
            passkey::passkey_challenge_payload("login", &exp_ch, "cred-1").as_bytes(),
        )
        .unwrap();
        let (st_exp, _) = call(
            &app,
            "POST",
            "/api/auth/passkey/login/verify",
            None,
            json!({"challenge": exp_ch, "credential_id": "cred-1", "signature_b64": exp_sig}),
        )
        .await;
        assert_eq!(st_exp, StatusCode::UNAUTHORIZED);

        // 3. Valid login succeeds and returns JWT.
        let (_, lopt) = call(
            &app,
            "POST",
            "/api/auth/passkey/login/options",
            None,
            Value::Null,
        )
        .await;
        let lch = lopt["challenge"].as_str().unwrap().to_string();
        let lsig = tiscord_crypto::ed25519_sign(
            &kp.secret_b64,
            passkey::passkey_challenge_payload("login", &lch, "cred-1").as_bytes(),
        )
        .unwrap();
        let (st_ok, lres) = call(
            &app,
            "POST",
            "/api/auth/passkey/login/verify",
            None,
            json!({"challenge": lch, "credential_id": "cred-1", "signature_b64": lsig}),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert!(lres["token"].is_string());

        // 4. Revoke passkey -> subsequent login is rejected.
        let (st_del, _) = call(
            &app,
            "DELETE",
            "/api/auth/passkeys/cred-1",
            Some(&tok),
            Value::Null,
        )
        .await;
        assert_eq!(st_del, StatusCode::OK);
        let (_, lopt2) = call(
            &app,
            "POST",
            "/api/auth/passkey/login/options",
            None,
            Value::Null,
        )
        .await;
        let lch2 = lopt2["challenge"].as_str().unwrap().to_string();
        let lsig2 = tiscord_crypto::ed25519_sign(
            &kp.secret_b64,
            passkey::passkey_challenge_payload("login", &lch2, "cred-1").as_bytes(),
        )
        .unwrap();
        let (st_rev, _) = call(
            &app,
            "POST",
            "/api/auth/passkey/login/verify",
            None,
            json!({"challenge": lch2, "credential_id": "cred-1", "signature_b64": lsig2}),
        )
        .await;
        assert_eq!(st_rev, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn oidc_sso_cancellation_and_duplicate_subject_defense() {
        let state = test_state().await;
        let app = router(state.clone());

        // Unconfigured provider fails closed with 403 Forbidden (no unauthenticated bypass).
        let (st_unconf, _) = call(
            &app,
            "POST",
            "/api/auth/sso/start",
            None,
            json!({"provider": "okta"}),
        )
        .await;
        assert_eq!(st_unconf, StatusCode::FORBIDDEN);

        // Spin up a local mock OIDC token endpoint returning a signed HS256 ID token.
        let hs256_secret = "test-oidc-hs256-signing-secret-32bytes!";
        let mock_nonces: std::sync::Arc<
            std::sync::Mutex<std::collections::HashMap<String, String>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let mock_nonces_srv = mock_nonces.clone();
        let mock_router = Router::new().route(
            "/token",
            axum::routing::post(move |body: String| {
                let nonces = mock_nonces_srv.clone();
                async move {
                    let params: std::collections::HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    let code = params.get("code").cloned().unwrap_or_default();
                    let nonce = nonces
                        .lock()
                        .unwrap()
                        .remove(&code)
                        .unwrap_or_else(|| "missing".into());
                    let claims = json!({
                        "iss": "https://idp.corp.example",
                        "aud": "tiscord-client",
                        "sub": "sub-123",
                        "exp": (now() + 300) as usize,
                        "nonce": nonce,
                        "email": "a@corp.example",
                        "preferred_username": "corp_alice",
                    });
                    let id_token = jsonwebtoken::encode(
                        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
                        &claims,
                        &jsonwebtoken::EncodingKey::from_secret(hs256_secret.as_bytes()).unwrap(),
                    )
                    .unwrap();
                    axum::Json(json!({ "id_token": id_token, "token_type": "Bearer" }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let mock_task = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_router).await;
        });

        state
            .oidc_states
            .register_provider(oidc::OidcProviderConfig {
                id: "okta".into(),
                issuer: "https://idp.corp.example".into(),
                authorization_endpoint: format!("http://{mock_addr}/authorize"),
                token_endpoint: format!("http://{mock_addr}/token"),
                jwks_uri: None,
                hs256_secret: Some(hs256_secret.into()),
                client_id: "tiscord-client".into(),
                client_secret: "tiscord-secret".into(),
                redirect_uri: "https://app.example/sso/callback".into(),
            });

        let extract_nonce = |auth_url: &str| -> String {
            let parsed = url::Url::parse(auth_url).unwrap();
            parsed
                .query_pairs()
                .find(|(k, _)| k == "nonce")
                .map(|(_, v)| v.into_owned())
                .unwrap()
        };

        // Cancelled SSO flow returns 400 and does NOT create an account.
        let (st_s0, st_start) = call(
            &app,
            "POST",
            "/api/auth/sso/start",
            None,
            json!({"provider": "okta"}),
        )
        .await;
        assert_eq!(st_s0, StatusCode::OK);
        let (st_cancel, _) = call(
            &app,
            "POST",
            "/api/auth/sso/callback",
            None,
            json!({"state": st_start["state"], "error": "access_denied"}),
        )
        .await;
        assert_eq!(st_cancel, StatusCode::BAD_REQUEST);

        // Forged callback without authorization code is rejected (400).
        let (_, st_forged) = call(
            &app,
            "POST",
            "/api/auth/sso/start",
            None,
            json!({"provider": "okta"}),
        )
        .await;
        let (st_no_code, _) = call(
            &app,
            "POST",
            "/api/auth/sso/callback",
            None,
            json!({"state": st_forged["state"], "subject": "sub-123"}),
        )
        .await;
        assert_eq!(st_no_code, StatusCode::BAD_REQUEST);

        // Successful SSO login exchanges authorization code with IdP and verifies signed ID token.
        let (st_s1, st1) = call(
            &app,
            "POST",
            "/api/auth/sso/start",
            None,
            json!({"provider": "okta"}),
        )
        .await;
        assert_eq!(st_s1, StatusCode::OK);
        mock_nonces.lock().unwrap().insert(
            "code-alice-1".into(),
            extract_nonce(st1["authorization_url"].as_str().unwrap()),
        );
        let (st_ok, sso_a) = call(
            &app,
            "POST",
            "/api/auth/sso/callback",
            None,
            json!({"state": st1["state"], "code": "code-alice-1"}),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "sso login failed: {sso_a}");
        assert!(sso_a["token"].is_string());

        // Another user trying to link the same duplicate subject gets 409 Conflict (no hijack).
        let (_, bob) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "sso_bob", "password": "password123"}),
        )
        .await;
        let tb = bob["token"].as_str().unwrap().to_string();
        let (st_sl, st_link) = call(
            &app,
            "POST",
            "/api/auth/sso/link",
            Some(&tb),
            json!({"provider": "okta"}),
        )
        .await;
        assert_eq!(st_sl, StatusCode::OK);
        mock_nonces.lock().unwrap().insert(
            "code-bob-dup".into(),
            extract_nonce(st_link["authorization_url"].as_str().unwrap()),
        );
        let (st_dup, _) = call(
            &app,
            "POST",
            "/api/auth/sso/callback",
            None,
            json!({"state": st_link["state"], "code": "code-bob-dup"}),
        )
        .await;
        assert_eq!(st_dup, StatusCode::CONFLICT);
        mock_task.abort();
    }

    #[tokio::test]
    async fn guild_filtered_search_connections_profiles_and_group_call_tokens() {
        let state = legacy_guild_state().await;
        let app = router(state);

        let (_, a) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "w1_alice", "password": "password123"}),
        )
        .await;
        let ta = a["token"].as_str().unwrap().to_string();
        let (_, b) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "w1_bob", "password": "password123"}),
        )
        .await;
        let tb = b["token"].as_str().unwrap().to_string();
        let uid_b = b["user"]["id"].as_str().unwrap().to_string();
        let (_, c) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "w1_outsider", "password": "password123"}),
        )
        .await;
        let tc = c["token"].as_str().unwrap().to_string();

        // C02: Filtered guild search (from:, in:, has:link, after:, before:).
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "Search Guild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let ch = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["kind"] == "text")
            .unwrap();
        let cid = ch["id"].as_str().unwrap();
        let cname = ch["name"].as_str().unwrap();
        let _ = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&ta),
            json!({"content": "check https://tiscord.dev release"}),
        )
        .await;
        let _ = call(
            &app,
            "POST",
            &format!("/api/channels/{cid}/messages"),
            Some(&ta),
            json!({"content": "plain note without url"}),
        )
        .await;
        let (st_s, res_s) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/search?q=from:w1_alice%20in:{cname}%20has:link%20after:1"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st_s, StatusCode::OK);
        assert_eq!(res_s.as_array().unwrap().len(), 1);
        assert!(
            res_s[0]["content"]
                .as_str()
                .unwrap()
                .contains("https://tiscord.dev")
        );

        // B03: Connected accounts (connect, toggle show_on_profile, disconnect).
        let (st_c1, _) = call(
            &app,
            "PUT",
            "/api/me/connections/spotify",
            Some(&ta),
            json!({"external_id": "sp-1", "display_name": "Alice DJ", "show_on_profile": true}),
        )
        .await;
        assert_eq!(st_c1, StatusCode::OK);
        let (_, conns) = call(&app, "GET", "/api/me/connections", Some(&ta), Value::Null).await;
        assert_eq!(conns.as_array().unwrap().len(), 1);
        let (st_c2, _) = call(
            &app,
            "DELETE",
            "/api/me/connections/spotify",
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st_c2, StatusCode::OK);
        let (_, conns2) = call(&app, "GET", "/api/me/connections", Some(&ta), Value::Null).await;
        assert!(conns2.as_array().unwrap().is_empty());

        // B05: Per-guild profile independence & timed status expiry.
        let (_, g2) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "Second Guild"}),
        )
        .await;
        let gid2 = g2["id"].as_str().unwrap();
        let _ = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/me/profile"),
            Some(&ta),
            json!({"pronouns": "they/them", "bio": "Guild 1 bio"}),
        )
        .await;
        let _ = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid2}/me/profile"),
            Some(&ta),
            json!({"pronouns": "she/her", "bio": "Guild 2 bio"}),
        )
        .await;
        let (_, p1) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/me/profile"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let (_, p2) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid2}/me/profile"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(p1["bio"], "Guild 1 bio");
        assert_eq!(p2["bio"], "Guild 2 bio");
        // Expired timed status auto-clears.
        let _ = call(
            &app,
            "PUT",
            "/api/me/timed-status",
            Some(&ta),
            json!({"status_text": "BRB", "expires_at": now() - 5}),
        )
        .await;
        let (_, ts_res) = call(&app, "GET", "/api/me/timed-status", Some(&ta), Value::Null).await;
        assert!(ts_res["status_text"].is_null());

        // V01: Group call token — 2 members get tokens, outsider gets 403.
        let _ = call(
            &app,
            "POST",
            "/api/friends",
            Some(&ta),
            json!({"username": "w1_bob"}),
        )
        .await;
        let (_, fr) = call(&app, "GET", "/api/friends", Some(&tb), Value::Null).await;
        let req_id = fr["incoming"][0]["id"].as_str().unwrap();
        let _ = call(
            &app,
            "POST",
            &format!("/api/friends/{req_id}/accept"),
            Some(&tb),
            Value::Null,
        )
        .await;
        let (st_grp, grp) = call(
            &app,
            "POST",
            "/api/groups",
            Some(&ta),
            json!({"name": "Squad Call", "member_ids": [uid_b]}),
        )
        .await;
        assert_eq!(st_grp, StatusCode::OK);
        let group_id = grp["id"].as_str().unwrap();
        let (st_t1, t1) = call(
            &app,
            "POST",
            &format!("/api/groups/{group_id}/call-token"),
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st_t1, StatusCode::OK);
        assert!(t1["token"].is_string());
        let (st_t2, t2) = call(
            &app,
            "POST",
            &format!("/api/groups/{group_id}/call-token"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st_t2, StatusCode::OK);
        assert!(t2["token"].is_string());
        let (st_t3, _) = call(
            &app,
            "POST",
            &format!("/api/groups/{group_id}/call-token"),
            Some(&tc),
            Value::Null,
        )
        .await;
        assert_eq!(st_t3, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn c09_b01_b02_private_threads_ephemeral_bots_and_rich_presence() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        let (_, a) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "tbr_alice", "password": "password123"}),
        )
        .await;
        let ta = a["token"].as_str().unwrap().to_string();
        let (_, b) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "tbr_bob", "password": "password123"}),
        )
        .await;
        let tb = b["token"].as_str().unwrap().to_string();
        reserve_primary(&state).await;

        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&ta),
            json!({"name": "TBR Guild"}),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let inv = g["invite_code"].as_str().unwrap().to_string();
        let _ = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&tb),
            json!({"code": inv}),
        )
        .await;
        let (_, chans) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let cid = chans
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "text")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // C09: Private thread — Alice creates private thread without Bob -> Bob gets 403 and does not see it in list_threads.
        let (st_pt, pt) = call(
            &app,
            "POST",
            &format!("/api/v1/channels/{cid}/threads/private"),
            Some(&ta),
            json!({"name": "Secret Ops", "is_private": true}),
        )
        .await;
        assert_eq!(st_pt, StatusCode::OK);
        let tid = pt["id"].as_str().unwrap();

        // Creating a second private thread in the same channel must NOT fail with a UNIQUE error.
        let (st_pt2, _) = call(
            &app,
            "POST",
            &format!("/api/v1/channels/{cid}/threads/private"),
            Some(&ta),
            json!({"name": "Secret Ops 2", "is_private": true}),
        )
        .await;
        assert_eq!(st_pt2, StatusCode::OK);

        // Bob must NOT see Alice's private threads in GET /api/channels/{cid}/threads.
        let (st_bob_list, bob_threads) = call(
            &app,
            "GET",
            &format!("/api/channels/{cid}/threads"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st_bob_list, StatusCode::OK);
        assert!(
            bob_threads.as_array().unwrap().is_empty(),
            "non-member Bob must not see private threads"
        );

        let (st_bob_view, _) = call(
            &app,
            "GET",
            &format!("/api/threads/{tid}/messages"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(st_bob_view, StatusCode::FORBIDDEN);
        let (st_alice_post, _) = call(
            &app,
            "POST",
            &format!("/api/threads/{tid}/messages"),
            Some(&ta),
            json!({"content": "hi"}),
        )
        .await;
        assert_eq!(st_alice_post, StatusCode::OK);
        // Lock thread -> further posts are rejected (403).
        let (st_lock, _) = call(
            &app,
            "PATCH",
            &format!("/api/v1/threads/{tid}/state"),
            Some(&ta),
            json!({"locked": true}),
        )
        .await;
        assert_eq!(st_lock, StatusCode::OK);
        let (st_after_lock, _) = call(
            &app,
            "POST",
            &format!("/api/threads/{tid}/messages"),
            Some(&ta),
            json!({"content": "blocked"}),
        )
        .await;
        assert_eq!(st_after_lock, StatusCode::FORBIDDEN);

        // B01: Bot must be invited to guild before registering guild commands or handling interactions.
        let (_, bot) = call(
            &app,
            "POST",
            "/api/bots",
            Some(&ta),
            json!({"username": "slash_bot"}),
        )
        .await;
        let bot_id = bot["bot"]["id"].as_str().unwrap();
        let bot_tok = bot["token"].as_str().unwrap();
        let (st_inv_bot, _) = call(
            &app,
            "POST",
            &format!("/api/bots/{bot_id}/invite"),
            Some(&ta),
            json!({"guild_id": gid}),
        )
        .await;
        assert_eq!(st_inv_bot, StatusCode::OK);
        let req_reg = Request::builder()
            .method("POST")
            .uri("/api/bots/commands")
            .header("authorization", format!("Bot {bot_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"guild_id": gid, "name": "ping", "description": "Pong"}).to_string(),
            ))
            .unwrap();
        let res_reg = app.clone().oneshot(req_reg).await.unwrap();
        assert_eq!(res_reg.status(), StatusCode::OK);

        // Non-owner Bob cannot spoof a bot's response_content.
        let (st_spoof, _) = call(
            &app,
            "POST",
            &format!("/api/v1/channels/{cid}/interactions"),
            Some(&tb),
            json!({"bot_id": bot_id, "kind": "slash", "payload": {"cmd": "ping"}, "response_content": "spoofed", "ephemeral": false}),
        )
        .await;
        assert_eq!(st_spoof, StatusCode::FORBIDDEN);

        let (st_int, _) = call(
            &app,
            "POST",
            &format!("/api/v1/channels/{cid}/interactions"),
            Some(&ta),
            json!({"bot_id": bot_id, "kind": "slash", "payload": {"cmd": "ping"}, "response_content": "secret pong", "ephemeral": true}),
        )
        .await;
        assert_eq!(st_int, StatusCode::OK);
        let (_, a_ints) = call(
            &app,
            "GET",
            &format!("/api/v1/channels/{cid}/interactions"),
            Some(&ta),
            Value::Null,
        )
        .await;
        let (_, b_ints) = call(
            &app,
            "GET",
            &format!("/api/v1/channels/{cid}/interactions"),
            Some(&tb),
            Value::Null,
        )
        .await;
        assert_eq!(a_ints.as_array().unwrap().len(), 1);
        assert!(
            b_ints.as_array().unwrap().is_empty(),
            "ephemeral response must only be visible to requester"
        );

        // B02: Rich Presence set + clear on disconnect/disable.
        let (st_rp, rp) = call(
            &app,
            "PUT",
            "/api/v1/me/rich-presence",
            Some(&ta),
            json!({"app_name": "VS Code", "details": "Editing Rust", "state": "Tiscord", "join_secret": "j1"}),
        )
        .await;
        assert_eq!(st_rp, StatusCode::OK);
        assert_eq!(rp["active"], true);
        let (st_rp_clr, rp_clr) = call(
            &app,
            "DELETE",
            "/api/v1/me/rich-presence",
            Some(&ta),
            Value::Null,
        )
        .await;
        assert_eq!(st_rp_clr, StatusCode::OK);
        assert_eq!(rp_clr["active"], false);
    }

    #[tokio::test]
    async fn s05_and_v07_full_v1_contract_openapi_and_voice_status_permissions() {
        let state = legacy_guild_state().await;
        let app = router(state.clone());

        // 1. OpenAPI 3.1 contract covers all public route groups and documents ApiError schema.
        let (st_doc, spec) = call(&app, "GET", "/api/v1/openapi.json", None, Value::Null).await;
        assert_eq!(st_doc, StatusCode::OK);
        assert_eq!(spec["openapi"], "3.1.0");
        assert_eq!(spec["info"]["version"], env!("CARGO_PKG_VERSION"));
        let paths = spec["paths"].as_object().expect("openapi paths object");
        assert!(
            paths.len() >= 100,
            "expected full route coverage in OpenAPI, found {}",
            paths.len()
        );
        for required_path in [
            "/node/info",
            "/auth/register",
            "/auth/login",
            "/auth/sessions",
            "/guilds",
            "/guilds/{id}/channels",
            "/guilds/{id}/members",
            "/channels/{id}/messages",
            "/channels/{id}/voice-status",
            "/friends",
            "/dms",
            "/groups",
            "/uploads",
            "/games",
            "/calls",
        ] {
            assert!(
                paths.contains_key(required_path),
                "missing {required_path} in OpenAPI spec"
            );
        }

        // 2. /api/v1/* and legacy /api/* both serve full workflows and match ApiError contract.
        let (st_err, err_body) = call(&app, "GET", "/api/v1/guilds", None, Value::Null).await;
        assert_eq!(st_err, StatusCode::UNAUTHORIZED);
        assert_eq!(err_body["code"], "UNAUTHORIZED");
        assert!(err_body["error"].is_string());

        let (st_reg, reg) = call(
            &app,
            "POST",
            "/api/v1/auth/register",
            None,
            json!({"username": "s05_owner", "password": "password123"}),
        )
        .await;
        assert_eq!(st_reg, StatusCode::OK);
        let t_owner = reg["token"].as_str().unwrap().to_string();
        let owner_id = reg["user"]["id"].as_str().unwrap().to_string();

        let (st_out, out_reg) = call(
            &app,
            "POST",
            "/api/auth/register",
            None,
            json!({"username": "s05_outsider", "password": "password123"}),
        )
        .await;
        assert_eq!(st_out, StatusCode::OK);
        let t_outsider = out_reg["token"].as_str().unwrap().to_string();
        reserve_primary(&state).await;

        let (st_g, g) = call(
            &app,
            "POST",
            "/api/v1/guilds",
            Some(&t_owner),
            json!({"name": "Contract Guild"}),
        )
        .await;
        assert_eq!(st_g, StatusCode::OK);
        let gid = g["id"].as_str().unwrap().to_string();

        // Both /api/v1/ and legacy /api/ return identical managed hub_admin & public resources.
        let (st_ch_v1, ch_v1) = call(
            &app,
            "GET",
            &format!("/api/v1/guilds/{gid}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        let (st_ch_leg, ch_leg) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/channels"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(st_ch_v1, StatusCode::OK);
        assert_eq!(st_ch_leg, StatusCode::OK);
        assert_eq!(ch_v1, ch_leg);

        let (st_games_v1, games_v1) =
            call(&app, "GET", "/api/v1/games", Some(&t_owner), Value::Null).await;
        let (st_games_leg, games_leg) =
            call(&app, "GET", "/api/games", Some(&t_owner), Value::Null).await;
        assert_eq!(st_games_v1, StatusCode::OK);
        assert_eq!(st_games_leg, StatusCode::OK);
        assert_eq!(games_v1, games_leg);

        // 3. V07: Voice channel status + pre-Watch stream thumbnail are strictly permission-gated.
        let voice_cid = ch_v1
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "voice")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let tiny_jpeg = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q==";
        // Uploading a thumbnail while NOT active in the voice channel is rejected (403).
        let (st_not_in_voice, _) = call(
            &app,
            "PUT",
            &format!("/api/v1/channels/{voice_cid}/voice-status"),
            Some(&t_owner),
            json!({"thumbnail": tiny_jpeg}),
        )
        .await;
        assert_eq!(st_not_in_voice, StatusCode::FORBIDDEN);

        // Join voice channel first, then status + thumbnail update succeeds.
        state
            .hub
            .voice_join(crate::hub::VoiceState {
                user_id: owner_id.clone(),
                username: "s05_owner".into(),
                guild_id: gid.clone(),
                channel_id: voice_cid.clone(),
                camera_on: false,
                sharing: true,
                self_muted: false,
                self_deafened: false,
                server_muted: false,
                server_deafened: false,
                priority: false,
                socket: 42,
            })
            .await;

        let (st_put, vs_res) = call(
            &app,
            "PUT",
            &format!("/api/v1/channels/{voice_cid}/voice-status"),
            Some(&t_owner),
            json!({"status": "Ranked Match — Join in!", "thumbnail": tiny_jpeg}),
        )
        .await;
        assert_eq!(st_put, StatusCode::OK, "{vs_res}");
        assert_eq!(vs_res["status"], "Ranked Match — Join in!");
        assert_eq!(vs_res["thumbnails"][&owner_id]["data_url"], tiny_jpeg);

        // Authorized viewer sees status & thumbnail via both /api/v1 and /api.
        let (st_get_v1, get_v1) = call(
            &app,
            "GET",
            &format!("/api/v1/channels/{voice_cid}/voice-status"),
            Some(&t_owner),
            Value::Null,
        )
        .await;
        assert_eq!(st_get_v1, StatusCode::OK);
        assert_eq!(get_v1["status"], "Ranked Match — Join in!");

        // Outsider without PERM_VIEW_CHANNEL is rejected with 403 + machine-readable FORBIDDEN code.
        let (st_unauth_get, unauth_body) = call(
            &app,
            "GET",
            &format!("/api/v1/channels/{voice_cid}/voice-status"),
            Some(&t_outsider),
            Value::Null,
        )
        .await;
        assert_eq!(st_unauth_get, StatusCode::FORBIDDEN);
        assert_eq!(unauth_body["code"], "FORBIDDEN");

        // Invalid thumbnail scheme is rejected with 400 + BAD_REQUEST code.
        let (st_bad, bad_body) = call(
            &app,
            "PUT",
            &format!("/api/v1/channels/{voice_cid}/voice-status"),
            Some(&t_owner),
            json!({"thumbnail": "data:text/html;base64,PHNjcmlwdD4="}),
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);
        assert_eq!(bad_body["code"], "BAD_REQUEST");

        // Pushes must respect the same password gate as the initial preview request.
        let (joined, _) = call(
            &app,
            "POST",
            "/api/guilds/join",
            Some(&t_outsider),
            json!({"code": g["invite_code"]}),
        )
        .await;
        assert_eq!(joined, StatusCode::OK);
        let viewer = out_reg["user"]["id"].as_str().unwrap();
        sqlx::query("UPDATE channels SET password_hash = 'locked' WHERE id = ?")
            .bind(&voice_cid)
            .execute(&state.db)
            .await
            .unwrap();
        let mut events = state.hub.register(viewer).await;
        for allowed in [false, true] {
            if allowed {
                state
                    .hub
                    .record_voice_pass(viewer, &voice_cid, now() + 60)
                    .await;
            }
            let (st, _) = call(
                &app,
                "PUT",
                &format!("/api/v1/channels/{voice_cid}/voice-status"),
                Some(&t_owner),
                json!({"thumbnail": tiny_jpeg}),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let mut received = false;
            while let Ok(event) = events.try_recv() {
                if event.contains("voice.channel_status") && event.contains(tiny_jpeg) {
                    received = true;
                }
            }
            assert_eq!(received, allowed);
        }

        // Leaving voice clears the caller's pre-Watch thumbnail automatically.
        state.hub.voice_leave(&owner_id, Some(42)).await;
        let after_leave = state.hub.get_voice_channel_status(&voice_cid).await;
        assert!(after_leave.thumbnails.is_empty());
    }

    #[tokio::test]
    async fn music_bot_link_is_scoped_and_revocable() {
        let s = test_state().await;
        let app = router(s.clone());
        let (owner, _) = register(&app, "owner_link").await;
        reserve_primary(&s).await;
        let (other, _) = register(&app, "other_link").await;
        let (_, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&owner),
            json!({"name":"Studio"}),
        )
        .await;
        assert_eq!(g["is_encrypted"], true);
        let gid = g["id"].as_str().unwrap();
        let (_, bot) = call(
            &app,
            "POST",
            "/api/bots",
            Some(&owner),
            json!({"username":"player_link"}),
        )
        .await;
        let id = bot["bot"]["id"].as_str().unwrap();
        let path = format!("/api/guilds/{gid}/music/bot");
        let body = json!({"bot_id":id});
        assert!(
            !call(&app, "PUT", &path, Some(&other), body.clone())
                .await
                .0
                .is_success()
        );
        assert_eq!(
            call(&app, "PUT", &path, Some(&owner), body).await.0,
            StatusCode::OK
        );
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM guild_members WHERE guild_id=? AND user_id=?")
                .bind(gid)
                .bind(id)
                .fetch_one(&s.db)
                .await
                .unwrap();
        assert_eq!(count, 0);
        let (_, apps) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/apps"),
            Some(&owner),
            Value::Null,
        )
        .await;
        assert_eq!(apps["music_bot"]["id"], id);
        assert_eq!(
            call(&app, "PUT", &path, Some(&owner), json!({"bot_id":""}))
                .await
                .0,
            StatusCode::OK
        );
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM guild_music_links")
            .fetch_one(&s.db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    #[ignore = "set TISCORD_MUSIC_BOT_BIN to a standalone bot executable"]
    async fn music_bot_dj_roles_fair_queue_vote_skip_and_playlists() {
        let state = test_state().await;
        let app = router(state.clone());

        let (t_owner, owner_id) = register(&app, "music_owner").await;
        reserve_primary(&state).await;
        let (t_dj, dj_id) = register(&app, "music_dj").await;
        let (t_user, user_id) = register(&app, "music_listener").await;

        let (st_g, g) = call(
            &app,
            "POST",
            "/api/guilds",
            Some(&t_owner),
            json!({"name": "Music Studio"}),
        )
        .await;
        assert_eq!(st_g, StatusCode::OK);
        let gid = g["id"].as_str().unwrap().to_string();
        let code = g["invite_code"].as_str().unwrap().to_string();

        for tok in [&t_dj, &t_user] {
            let (st, _) = call(
                &app,
                "POST",
                "/api/guilds/join",
                Some(tok),
                json!({"code": code}),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }

        // Create a dedicated DJ role (without PERM_MANAGE_MUSIC bit) and assign it to dj_id.
        let (st_r, role) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/roles"),
            Some(&t_owner),
            json!({"name": "Head DJ", "color": "#1abc9c", "permissions": 0}),
        )
        .await;
        assert_eq!(st_r, StatusCode::OK);
        let dj_role_id = role["id"].as_str().unwrap().to_string();
        let (st_assign, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/members/{dj_id}/roles"),
            Some(&t_owner),
            json!({"role_ids": [dj_role_id]}),
        )
        .await;
        assert_eq!(st_assign, StatusCode::OK);

        let (status, bot) = call(
            &app,
            "POST",
            "/api/bots",
            Some(&t_owner),
            json!({"username":"player_bot"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let bot_id = bot["bot"]["id"].as_str().unwrap();
        let (status, _) = call(
            &app,
            "PUT",
            &format!("/api/guilds/{gid}/music/bot"),
            Some(&t_owner),
            json!({"bot_id":bot_id}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = app.clone();
        tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
        let dir = std::env::temp_dir().join(new_id());
        let mut child =
            tokio::process::Command::new(std::env::var("TISCORD_MUSIC_BOT_BIN").unwrap())
                .env("TISCORD_URL", format!("http://{addr}"))
                .env("TISCORD_BOT_TOKEN", bot["token"].as_str().unwrap())
                .env("MUSIC_BOT_ADMIN_ADDR", "127.0.0.1:0")
                .env("MUSIC_BOT_ADMIN_PASSWORD", new_id())
                .env("MUSIC_BOT_DATA_DIR", &dir)
                .env_remove("DATABASE_URL")
                .env_remove("MUSIC_BOT_CACHE_DIR")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while state
                .music_bridge
                .bot_for_guild(&state.db, &gid)
                .await
                .unwrap()
                .is_none()
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("bot failed to connect");

        // Configure guild DJ role + FairQueue + 50% vote skip.
        let (st_cfg, cfg_body) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}/music/settings"),
            Some(&t_owner),
            json!({"dj_role_id": dj_role_id, "queue_mode": "fair", "vote_skip_ratio": 50}),
        )
        .await;
        assert_eq!(st_cfg, StatusCode::OK);
        assert_eq!(cfg_body["settings"]["dj_role_id"], dj_role_id);

        // Verify GET /apps exposes built-in interactive Music Player UI.
        let (st_apps, apps) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/apps"),
            Some(&t_user),
            Value::Null,
        )
        .await;
        assert_eq!(st_apps, StatusCode::OK);
        assert_eq!(apps["built_in_apps"][0]["id"], "music-player");

        // Regular listener gets my_role == "member", DJ gets "dj".
        let (_, st_member) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/music/state"),
            Some(&t_user),
            Value::Null,
        )
        .await;
        assert_eq!(st_member["my_role"], "member");
        let (_, st_dj) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/music/state"),
            Some(&t_dj),
            Value::Null,
        )
        .await;
        assert_eq!(st_dj["my_role"], "dj");

        // Enqueue tracks: listener adds 2, DJ adds 1 — FairQueue should interleave upcoming tracks.
        let mk_track = |title: &str, url: &str| {
            json!({
                "track": {
                    "title": title,
                    "artist": "Test Artist",
                    "duration_ms": 180000,
                    "source": "youtube",
                    "source_url": url,
                    "resolved_query": url,
                    "thumbnail_url": null
                }
            })
        };
        // Playing/queuing while not connected to a voice channel must be rejected.
        let (st_no_voice, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/queue"),
            Some(&t_user),
            mk_track("Blocked", "https://youtu.be/blocked"),
        )
        .await;
        assert_eq!(st_no_voice, StatusCode::BAD_REQUEST);

        // Put listener + DJ in voice room A, and owner in a different voice room B.
        let join_vc = |uid: &str, uname: &str, cid: &str| crate::hub::VoiceState {
            user_id: uid.to_string(),
            username: uname.to_string(),
            guild_id: gid.clone(),
            channel_id: cid.to_string(),
            camera_on: false,
            sharing: false,
            self_muted: false,
            self_deafened: false,
            server_muted: false,
            server_deafened: false,
            priority: false,
            socket: 1,
        };
        state
            .hub
            .voice_join(join_vc(&user_id, "music_listener", "vc-room-a"))
            .await;
        state
            .hub
            .voice_join(join_vc(&dj_id, "music_dj", "vc-room-a"))
            .await;
        state
            .hub
            .voice_join(join_vc(&owner_id, "music_owner", "vc-room-b"))
            .await;

        let (s1, q1) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/queue"),
            Some(&t_user),
            mk_track("U1", "https://youtu.be/u1"),
        )
        .await;
        assert_eq!(s1, StatusCode::OK);
        let u1_id = q1["state"]["queue"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(q1["added_count"], 1);
        let url = q1["state"]["playback"]["current_track"]["stream_url"]
            .as_str()
            .unwrap();
        assert!(url.contains("?st="));
        // Seed the bot cache so the full streaming path is testable without a media provider.
        std::fs::write(dir.join("cache/fixture.mp3"), b"0123456789").unwrap();
        let db = sqlx::SqlitePool::connect(&format!("sqlite://{}/music_bot.db", dir.display()))
            .await
            .unwrap();
        sqlx::query("UPDATE music_queue SET cached_file='fixture.mp3', status='ready' WHERE id=?")
            .bind(&u1_id)
            .execute(&db)
            .await
            .unwrap();
        db.close().await;
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(url)
                    .header("range", "bytes=2-5")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.headers()["content-range"], "bytes 2-5/10");
        assert_eq!(
            &resp.into_body().collect().await.unwrap().to_bytes()[..],
            b"2345"
        );

        let (s2, q2) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/queue"),
            Some(&t_user),
            mk_track("U2", "https://youtu.be/u2"),
        )
        .await;
        assert_eq!(s2, StatusCode::OK);
        let u2_id = q2["state"]["queue"][1]["id"].as_str().unwrap().to_string();

        let (s3, q3) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/queue"),
            Some(&t_dj),
            mk_track("D1", "https://youtu.be/d1"),
        )
        .await;
        assert_eq!(s3, StatusCode::OK);
        // Upcoming order after currently playing U1 must put D1 ahead of U2!
        assert_eq!(q3["state"]["queue"][0]["title"], "U1");
        assert_eq!(q3["state"]["queue"][1]["title"], "D1");
        assert_eq!(q3["state"]["queue"][2]["title"], "U2");

        // Room B plays its own independent track without interfering with Room A.
        let (sb, qb) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/queue"),
            Some(&t_owner),
            mk_track("Room B Exclusive", "https://youtu.be/roomb"),
        )
        .await;
        assert_eq!(sb, StatusCode::OK);
        assert_eq!(qb["state"]["channel_id"], "vc-room-b");
        assert_eq!(qb["state"]["queue"].as_array().unwrap().len(), 1);
        assert_eq!(
            qb["state"]["playback"]["current_track"]["title"],
            "Room B Exclusive"
        );
        let (_, st_room_a) = call(
            &app,
            "GET",
            &format!("/api/guilds/{gid}/music/state"),
            Some(&t_user),
            Value::Null,
        )
        .await;
        assert_eq!(st_room_a["channel_id"], "vc-room-a");
        assert_eq!(st_room_a["playback"]["current_track"]["title"], "U1");

        // Listener cannot force-skip, clear, or remove DJ's track.
        let (st_fskip, _) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/control"),
            Some(&t_user),
            json!({"action": "skip"}),
        )
        .await;
        assert_eq!(st_fskip, StatusCode::FORBIDDEN);
        let (st_clear, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/music/queue"),
            Some(&t_user),
            Value::Null,
        )
        .await;
        assert_eq!(st_clear, StatusCode::FORBIDDEN);
        let d1_id = q3["state"]["queue"][1]["id"].as_str().unwrap().to_string();
        let (st_rm_other, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/music/queue/{d1_id}"),
            Some(&t_user),
            Value::Null,
        )
        .await;
        assert_eq!(st_rm_other, StatusCode::FORBIDDEN);

        // Listener CAN remove their own track (U2).
        let (st_rm_own, _) = call(
            &app,
            "DELETE",
            &format!("/api/guilds/{gid}/music/queue/{u2_id}"),
            Some(&t_user),
            Value::Null,
        )
        .await;
        assert_eq!(st_rm_own, StatusCode::OK);

        // Listener CAN vote-skip; with 1 listener it removes U1 from queue and advances to D1.
        let (st_vs, vs_body) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/control"),
            Some(&t_user),
            json!({"action": "vote_skip"}),
        )
        .await;
        assert_eq!(st_vs, StatusCode::OK);
        assert_eq!(vs_body["playback"]["current_track_id"], d1_id);
        assert_ne!(vs_body["playback"]["current_track_id"], u1_id);
        assert_eq!(vs_body["queue"].as_array().unwrap().len(), 1);

        // Save current queue as a persistent playlist & set as Auto-Playlist.
        let (st_pl, pl) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/playlists"),
            Some(&t_user),
            json!({"name": "Studio Mix", "save_current_queue": true}),
        )
        .await;
        assert_eq!(st_pl, StatusCode::OK);
        assert_eq!(pl["item_count"], 1);
        let pid = pl["id"].as_str().unwrap().to_string();

        let (st_auto, _) = call(
            &app,
            "PATCH",
            &format!("/api/guilds/{gid}/music/settings"),
            Some(&t_owner),
            json!({"auto_playlist_id": pid}),
        )
        .await;
        assert_eq!(st_auto, StatusCode::OK);

        // Track finishing naturally (`ended`) removes D1 and falls back to Auto-Playlist automatically!
        let (st_end, after_end) = call(
            &app,
            "POST",
            &format!("/api/guilds/{gid}/music/control"),
            Some(&t_dj),
            json!({"action": "ended", "track_id": d1_id}),
        )
        .await;
        assert_eq!(st_end, StatusCode::OK);
        assert_eq!(after_end["playback"]["is_playing"], true);
        assert_eq!(after_end["playback"]["current_track"]["is_auto"], 1);
        assert_eq!(after_end["queue"].as_array().unwrap().len(), 1);
        sqlx::query("INSERT INTO guild_bot_apps(guild_id,app_id,enabled) VALUES (?, 'music-player',0) ON CONFLICT(guild_id,app_id) DO UPDATE SET enabled=0").bind(&gid).execute(&state.db).await.unwrap();
        assert!(
            state
                .music_bridge
                .bot_for_guild(&state.db, &gid)
                .await
                .unwrap()
                .is_none()
        );
        let (status, _) = call(
            &app,
            "POST",
            &format!("/api/bots/{bot_id}/regenerate-token"),
            Some(&t_owner),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(state.music_bridge.connected_bots_summary().await.is_empty());
        child.kill().await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
