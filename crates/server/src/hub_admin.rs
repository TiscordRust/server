//! Only these management endpoints are shared. Never proxy arbitrary chat paths.
use super::*;
use axum::{
    Json,
    extract::{FromRequestParts, MatchedPath, Path, Request, State},
    middleware::Next,
    response::Response,
};
use error::{ApiError, ApiResult};
use serde_json::{Value, json};

#[derive(Clone)]
pub struct Delegation {
    pub guild_owner: String,
    pub operator: String,
}

pub fn routes(s: &AppState) -> (Router<AppState>, Router<AppState>) {
    let managed = Router::new()
        .route(
            "/guilds/{id}",
            patch(api::update_guild).delete(api::delete_guild),
        )
        .route(
            "/guilds/{id}/transfer",
            post(governance::transfer_ownership),
        )
        .route(
            "/guilds/{id}/icon",
            get(server_pro::get_guild_icon)
                .post(server_pro::upload_guild_icon)
                .delete(server_pro::delete_guild_icon)
                .layer(DefaultBodyLimit::max(
                    server_pro::MAX_ICON_BYTES + 512 * 1024,
                )),
        )
        .route(
            "/guilds/{id}/banner",
            get(server_pro::get_guild_banner)
                .post(server_pro::upload_guild_banner)
                .delete(server_pro::delete_guild_banner)
                .layer(DefaultBodyLimit::max(
                    server_pro::MAX_BANNER_BYTES + 512 * 1024,
                )),
        )
        .route(
            "/guilds/{id}/automod",
            get(server_pro::get_automod).put(server_pro::update_automod),
        )
        .route(
            "/guilds/{id}/stickers",
            get(server_pro::list_stickers)
                .post(server_pro::upload_sticker)
                .layer(DefaultBodyLimit::max(
                    server_pro::MAX_STICKER_BYTES + 512 * 1024,
                )),
        )
        .route(
            "/guilds/{id}/stickers/{sid}",
            delete(server_pro::delete_sticker),
        )
        .route(
            "/guilds/{id}/templates",
            get(server_pro::list_templates).post(server_pro::create_template),
        )
        .route(
            "/guilds/{id}/templates/{code}",
            delete(server_pro::delete_template),
        )
        .route("/guilds/{id}/invite", post(api::regenerate_invite))
        .route(
            "/guilds/{id}/invites",
            get(guild_extras::list_invites).post(guild_extras::create_invite),
        )
        .route(
            "/guilds/{id}/invites/{code}",
            delete(guild_extras::delete_invite),
        )
        .route(
            "/guilds/{id}/categories",
            get(guild_extras::list_categories).post(guild_extras::create_category),
        )
        .route(
            "/guilds/{id}/categories/reorder",
            put(guild_extras::reorder_categories),
        )
        .route(
            "/guilds/{id}/categories/{cat}",
            patch(guild_extras::update_category).delete(guild_extras::delete_category),
        )
        .route(
            "/guilds/{id}/channels",
            get(api::list_channels).post(api::create_channel),
        )
        .route(
            "/guilds/{id}/private-channels",
            post(api::create_private_channel),
        )
        .route(
            "/guilds/{id}/channels/{cid}/member-overrides/{uid}",
            put(guild_extras::set_member_override).delete(guild_extras::delete_member_override),
        )
        .route("/guilds/{id}/channels/reorder", put(api::reorder_channels))
        .route(
            "/guilds/{id}/channels/{cid}",
            patch(api::update_channel).delete(api::delete_channel),
        )
        .route(
            "/guilds/{id}/channels/{cid}/overrides",
            get(guild_extras::list_overrides),
        )
        .route(
            "/guilds/{id}/channels/{cid}/overrides/{rid}",
            put(guild_extras::set_override).delete(guild_extras::delete_override),
        )
        .route("/guilds/{id}/members", get(api::list_members))
        .route("/guilds/{id}/members/{uid}", delete(api::kick_member))
        .route(
            "/guilds/{id}/members/{uid}/nickname",
            put(api::set_nickname),
        )
        .route(
            "/guilds/{id}/members/{uid}/visibility",
            put(api::set_member_visibility),
        )
        .route("/guilds/{id}/members/{uid}/role", put(api::set_member_role))
        .route(
            "/guilds/{id}/members/{uid}/roles",
            put(roles::assign_member_roles),
        )
        .route(
            "/guilds/{id}/members/{uid}/timeout",
            put(guild_extras::timeout_member),
        )
        .route("/guilds/{id}/bans", get(guild_extras::list_bans))
        .route(
            "/guilds/{id}/bans/{uid}",
            delete(guild_extras::unban_member),
        )
        .route(
            "/guilds/{id}/audit-logs",
            get(guild_extras::list_audit_logs),
        )
        .route(
            "/guilds/{id}/roles",
            get(roles::list_roles).post(roles::create_role),
        )
        .route("/guilds/{id}/roles/reorder", put(roles::reorder_roles))
        .route(
            "/guilds/{id}/roles/{rid}",
            patch(roles::update_role).delete(roles::delete_role),
        )
        .route(
            "/guilds/{id}/emojis",
            get(community::list_emojis)
                .post(community::upload_emoji)
                .layer(DefaultBodyLimit::max(
                    community::MAX_EMOJI_BYTES + 256 * 1024,
                )),
        )
        .route("/guilds/{id}/emojis/{eid}", delete(community::delete_emoji))
        .route(
            "/guilds/{id}/soundboard",
            get(community::list_sounds)
                .post(community::upload_sound)
                .layer(DefaultBodyLimit::max(
                    community::MAX_SOUND_BYTES + 512 * 1024,
                )),
        )
        .route(
            "/guilds/{id}/soundboard/{sid}",
            delete(community::delete_sound),
        )
        .route("/guilds/{id}/voice/{uid}", post(roles::moderate_voice))
        .route(
            "/channels/{id}/webhooks",
            get(webhooks::list_channel_webhooks).post(webhooks::create_channel_webhook),
        )
        .route(
            "/webhooks/{id}",
            patch(webhooks::update_webhook).delete(webhooks::delete_webhook),
        );
    let api = Router::new()
        .nest("/api", managed.clone())
        .nest("/api/v1", managed.clone())
        .route_layer(axum::middleware::from_fn_with_state(s.clone(), gate));
    let panel = Router::new()
        .nest(
            "/api/admin/hub",
            managed.route("/guilds/{id}/bots/{bid}", post(add_bot)),
        )
        .route_layer(axum::middleware::from_fn_with_state(s.clone(), gate));
    (api, panel)
}

async fn add_bot(
    State(s): State<AppState>,
    auth::AuthUser(me): auth::AuthUser,
    Path((guild_id, bot)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    bots::add_to_guild(&s, me, bot, bots::InviteBotBody { guild_id }, false).await
}

async fn gate(
    State(s): State<AppState>,
    matched: MatchedPath,
    Path(params): Path<std::collections::HashMap<String, String>>,
    req: Request,
    next: Next,
) -> ApiResult<Response> {
    let path = matched.as_str();
    let panel = path.strip_prefix("/api/admin/hub");
    let resource = panel.unwrap_or_else(|| {
        path.strip_prefix("/api/v1")
            .or_else(|| path.strip_prefix("/api"))
            .unwrap_or(path)
    });
    let write = !matches!(req.method().as_str(), "GET" | "HEAD");
    if !write
        && panel.is_none()
        && matches!(
            resource,
            "/guilds/{id}/channels"
                | "/guilds/{id}/members"
                | "/guilds/{id}/roles"
                | "/guilds/{id}/categories"
                | "/guilds/{id}/icon"
                | "/guilds/{id}/banner"
                | "/guilds/{id}/soundboard"
                | "/guilds/{id}/stickers"
                | "/guilds/{id}/emojis"
        )
    {
        return Ok(next.run(req).await);
    }
    // Serialize Hub changes with authorization and execution, including indirect targets.
    let _guard = s.hub_guard.read().await;
    let id = params.get("id").ok_or(ApiError::NotFound)?;
    let query = match resource {
        "/channels/{id}/webhooks" => Some("SELECT guild_id FROM channels WHERE id=?"),
        "/webhooks/{id}" => Some("SELECT guild_id FROM channel_webhooks WHERE id=?"),
        _ => None,
    };
    let guild: String = if let Some(sql) = query {
        sqlx::query_scalar(sql)
            .bind(id)
            .fetch_optional(&s.db)
            .await?
            .ok_or(ApiError::NotFound)?
    } else {
        id.clone()
    };
    let primary = governance::load_instance_settings(&s)
        .await?
        .primary_guild_id
        .as_ref()
        == Some(&guild);
    if panel.is_none() {
        // Normal guild management (settings, roles, channels, invites, moderation,
        // webhooks, etc.) works directly in-app for every guild, including the Primary Hub,
        // governed by standard guild RBAC. Instance-level rules (e.g. refusing deletion of
        // the active Primary Hub or role quota overrides) remain enforced in their handlers.
        return Ok(next.run(req).await);
    }
    let (mut parts, body) = req.into_parts();
    let actor = admin::PanelUser::from_request_parts(&mut parts, &s).await?;
    if !actor.role.can_manage_hub() {
        return Err(ApiError::Forbidden("policy admin or owner role required"));
    }
    if (resource == "/guilds/{id}/transfer"
        || (resource == "/guilds/{id}" && parts.method == axum::http::Method::DELETE))
        && actor.role != admin::Role::Owner
    {
        return Err(ApiError::Forbidden("installation owner role required"));
    }
    if !primary
        || (query.is_some()
            && parts
                .headers
                .get("x-tiscord-hub")
                .and_then(|v| v.to_str().ok())
                != Some(guild.as_str()))
    {
        return Err(ApiError::Conflict("refresh the primary hub"));
    }
    // Reuse existing guild-owner validation, including protection of the owner
    // and role hierarchy. The independent panel audit records the real operator.
    let guild_owner = sqlx::query_scalar("SELECT owner_id FROM guilds WHERE id=?")
        .bind(&guild)
        .fetch_one(&s.db)
        .await?;
    parts.extensions.insert(Delegation {
        guild_owner,
        operator: actor.id.clone(),
    });
    let method = parts.method.clone();
    let mut res = next.run(Request::from_parts(parts, body)).await;
    res.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    if write {
        let mut conn = s.db.acquire().await?;
        admin::record(
            &mut conn,
            &actor,
            "hub.manage",
            &guild,
            json!({"method":method.as_str(),"route":resource,"status":res.status().as_u16()}),
        )
        .await?;
    }
    Ok(res)
}
