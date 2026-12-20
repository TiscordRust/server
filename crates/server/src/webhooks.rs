//! Channel Webhooks (`PERM_MANAGE_WEBHOOKS`) + `Masquerade` validation (`PERM_MASQUERADE`).
//! - Restricted to non-encrypted servers (`guilds.is_encrypted == 0`) so Post-Quantum E2EE
//!   zero-knowledge guarantees remain 100% intact.
//! - Unauthenticated execution endpoint `POST /api/webhooks/{id}/{token}` supports:
//!   1. Native Tiscord / Stoat JSON (`content`, `username`, `avatar_url`, `masquerade`)
//!   2. Discord-compatible Webhook JSON (`content`, `username`, `avatar_url`, `embeds`)
//!   3. GitHub Webhook events (`X-GitHub-Event: push | pull_request | issues | release | ping`)

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tiscord_crypto::{b64u_encode, random_bytes};

use crate::{
    AppState,
    auth::{AuthUser, hash_bot_token},
    error::{ApiError, ApiResult},
    new_id, now,
};

pub const MAX_WEBHOOKS_PER_CHANNEL: i64 = 15;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct MasqueradeIn {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default, alias = "colour")]
    pub color: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MasqueradeOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

pub fn validate_masquerade(input: Option<&MasqueradeIn>) -> ApiResult<Option<MasqueradeOut>> {
    let Some(m) = input else {
        return Ok(None);
    };

    let name = match m.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => {
            if n.chars().count() > 32 || n.chars().any(char::is_control) {
                return Err(ApiError::BadRequest(
                    "masquerade name must be 1-32 printable characters",
                ));
            }
            Some(n.to_string())
        }
        None => None,
    };

    let avatar = match m.avatar.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => {
            if url.len() > 512 || (!url.starts_with("https://") && !url.starts_with("http://")) {
                return Err(ApiError::BadRequest(
                    "masquerade avatar must be an http:// or https:// URL (<= 512 chars)",
                ));
            }
            Some(url.to_string())
        }
        None => None,
    };

    let color = match m.color.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => {
            let valid = c.len() == 7
                && c.starts_with('#')
                && c[1..].chars().all(|ch| ch.is_ascii_hexdigit());
            if !valid {
                return Err(ApiError::BadRequest(
                    "masquerade color must be a 6-digit hex color like #5865f2",
                ));
            }
            Some(c.to_ascii_lowercase())
        }
        None => None,
    };

    if name.is_none() && avatar.is_none() && color.is_none() {
        return Ok(None);
    }

    Ok(Some(MasqueradeOut {
        name,
        avatar,
        color,
    }))
}

#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct WebhookOut {
    pub id: String,
    pub guild_id: String,
    pub channel_id: String,
    pub creator_id: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub token: String,
    pub created_at: i64,
}

fn generate_webhook_secret() -> ApiResult<(String, String)> {
    let bytes = random_bytes::<24>().map_err(|e| ApiError::Internal(e.to_string()))?;
    let secret = b64u_encode(&bytes);
    let hash = hash_bot_token(&secret);
    Ok((secret, hash))
}

pub async fn list_channel_webhooks(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel_id): Path<String>,
) -> ApiResult<Json<Vec<WebhookOut>>> {
    let ch: Option<(String,)> = sqlx::query_as("SELECT guild_id FROM channels WHERE id = ?")
        .bind(&channel_id)
        .fetch_optional(&s.db)
        .await?;
    let (guild_id,) = ch.ok_or(ApiError::NotFound)?;

    crate::roles::require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        crate::roles::PERM_MANAGE_WEBHOOKS,
        "missing Manage Webhooks permission",
    )
    .await?;

    let rows: Vec<WebhookOut> = sqlx::query_as(
        "SELECT id, guild_id, channel_id, creator_id, name, avatar_url, token_secret AS token, created_at
         FROM channel_webhooks
         WHERE channel_id = ?
         ORDER BY created_at DESC",
    )
    .bind(&channel_id)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateWebhookBody {
    pub name: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
}

pub async fn create_channel_webhook(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(channel_id): Path<String>,
    Json(b): Json<CreateWebhookBody>,
) -> ApiResult<Json<WebhookOut>> {
    let ch: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT c.guild_id, c.kind, g.is_encrypted
         FROM channels c JOIN guilds g ON g.id = c.guild_id
         WHERE c.id = ?",
    )
    .bind(&channel_id)
    .fetch_optional(&s.db)
    .await?;
    let (guild_id, kind, is_encrypted) = ch.ok_or(ApiError::NotFound)?;
    if kind != "text" && kind != "voice" {
        return Err(ApiError::BadRequest("unsupported channel kind"));
    }
    if is_encrypted != 0 {
        return Err(ApiError::BadRequest(
            "webhooks are disabled in Post-Quantum E2EE servers to preserve zero-knowledge",
        ));
    }

    crate::roles::require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        crate::roles::PERM_MANAGE_WEBHOOKS,
        "missing Manage Webhooks permission",
    )
    .await?;

    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 32 || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("webhook name must be 1-32 characters"));
    }
    let avatar_url = match b
        .avatar_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        Some(u) => {
            if u.len() > 512 || (!u.starts_with("https://") && !u.starts_with("http://")) {
                return Err(ApiError::BadRequest(
                    "avatar_url must be an http:// or https:// URL",
                ));
            }
            Some(u.to_string())
        }
        None => None,
    };

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM channel_webhooks WHERE channel_id = ?")
            .bind(&channel_id)
            .fetch_one(&s.db)
            .await?;
    if count >= MAX_WEBHOOKS_PER_CHANNEL {
        return Err(ApiError::BadRequest(
            "maximum of 15 webhooks per channel reached",
        ));
    }

    let id = new_id();
    let bot_user_id = new_id();
    let bot_username = format!("webhook_{}", &id.replace('-', "")[..10]);
    let (token_secret, token_hash) = generate_webhook_secret()?;
    let created_at = now();

    let mut tx = s.db.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, is_bot, created_at)
         VALUES (?, ?, '!webhook', 1, ?)",
    )
    .bind(&bot_user_id)
    .bind(&bot_username)
    .bind(created_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO channel_webhooks
         (id, guild_id, channel_id, creator_id, bot_user_id, name, avatar_url, token_hash, token_secret, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&guild_id)
    .bind(&channel_id)
    .bind(&me)
    .bind(&bot_user_id)
    .bind(name)
    .bind(&avatar_url)
    .bind(&token_hash)
    .bind(&token_secret)
    .bind(created_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    crate::roles::log_audit(&s, &guild_id, &me, "webhook.created", Some(&id), name).await;

    Ok(Json(WebhookOut {
        id,
        guild_id,
        channel_id,
        creator_id: me,
        name: name.to_string(),
        avatar_url,
        token: token_secret,
        created_at,
    }))
}

#[derive(Deserialize)]
pub struct UpdateWebhookBody {
    pub name: Option<String>,
    pub avatar_url: Option<String>,
}

pub async fn update_webhook(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(webhook_id): Path<String>,
    Json(b): Json<UpdateWebhookBody>,
) -> ApiResult<Json<WebhookOut>> {
    let existing: Option<WebhookOut> = sqlx::query_as(
        "SELECT id, guild_id, channel_id, creator_id, name, avatar_url, token_secret AS token, created_at
         FROM channel_webhooks WHERE id = ?",
    )
    .bind(&webhook_id)
    .fetch_optional(&s.db)
    .await?;
    let mut wh = existing.ok_or(ApiError::NotFound)?;

    crate::roles::require_channel_perm(
        &s,
        &wh.guild_id,
        &wh.channel_id,
        &me,
        crate::roles::PERM_MANAGE_WEBHOOKS,
        "missing Manage Webhooks permission",
    )
    .await?;

    if let Some(ref raw_name) = b.name {
        let n = raw_name.trim();
        if n.is_empty() || n.chars().count() > 32 || n.chars().any(char::is_control) {
            return Err(ApiError::BadRequest("webhook name must be 1-32 characters"));
        }
        wh.name = n.to_string();
    }
    if let Some(ref raw_av) = b.avatar_url {
        let u = raw_av.trim();
        if u.is_empty() {
            wh.avatar_url = None;
        } else if u.len() > 512 || (!u.starts_with("https://") && !u.starts_with("http://")) {
            return Err(ApiError::BadRequest(
                "avatar_url must be an http:// or https:// URL",
            ));
        } else {
            wh.avatar_url = Some(u.to_string());
        }
    }

    sqlx::query("UPDATE channel_webhooks SET name = ?, avatar_url = ? WHERE id = ?")
        .bind(&wh.name)
        .bind(&wh.avatar_url)
        .bind(&wh.id)
        .execute(&s.db)
        .await?;

    Ok(Json(wh))
}

pub async fn delete_webhook(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(webhook_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT guild_id, channel_id, name FROM channel_webhooks WHERE id = ?")
            .bind(&webhook_id)
            .fetch_optional(&s.db)
            .await?;
    let (guild_id, channel_id, name) = row.ok_or(ApiError::NotFound)?;

    crate::roles::require_channel_perm(
        &s,
        &guild_id,
        &channel_id,
        &me,
        crate::roles::PERM_MANAGE_WEBHOOKS,
        "missing Manage Webhooks permission",
    )
    .await?;

    sqlx::query("DELETE FROM channel_webhooks WHERE id = ?")
        .bind(&webhook_id)
        .execute(&s.db)
        .await?;

    crate::roles::log_audit(
        &s,
        &guild_id,
        &me,
        "webhook.deleted",
        Some(&webhook_id),
        &name,
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

// ---------- Unauthenticated Token-Verified Execution (Stoat / Discord / GitHub Compatible) ----------

#[derive(Deserialize, Default)]
struct DiscordEmbedField {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize, Default)]
struct DiscordEmbed {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    fields: Vec<DiscordEmbedField>,
}

#[derive(Deserialize, Default)]
struct WebhookExecPayload {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    text: Option<String>, // Slack-compatible fallback (`{"text": "..."}`)
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    masquerade: Option<MasqueradeIn>,
    #[serde(default)]
    embeds: Vec<DiscordEmbed>,
}

fn format_github_event(event_kind: &str, v: &Value) -> Option<(String, Option<String>)> {
    let repo = v["repository"]["full_name"]
        .as_str()
        .unwrap_or("repository");
    let sender = v["sender"]["login"]
        .as_str()
        .map(|s| format!("GitHub · {s}"));
    let text = match event_kind {
        "ping" => {
            let zen = v["zen"].as_str().unwrap_or("Webhook connected!");
            format!("✅ **GitHub Webhook connected** for `{repo}` — *{zen}*")
        }
        "push" => {
            let branch = v["ref"]
                .as_str()
                .unwrap_or("HEAD")
                .trim_start_matches("refs/heads/");
            let commits = v["commits"].as_array();
            let count = commits.map_or(0, Vec::len);
            if count == 0 {
                return None;
            }
            let mut lines = vec![format!("🔨 **[{repo}:{branch}]** {count} new commit(s):")];
            if let Some(arr) = commits {
                for c in arr.iter().take(5) {
                    let sha: String = c["id"].as_str().unwrap_or("").chars().take(7).collect();
                    let msg = c["message"]
                        .as_str()
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("");
                    let url = c["url"].as_str().unwrap_or("");
                    if !url.is_empty() {
                        lines.push(format!("> `{sha}` {msg} ({url})"));
                    } else {
                        lines.push(format!("> `{sha}` {msg}"));
                    }
                }
            }
            lines.join("\n")
        }
        "pull_request" => {
            let action = v["action"].as_str().unwrap_or("updated");
            let num = v["pull_request"]["number"].as_i64().unwrap_or(0);
            let title = v["pull_request"]["title"]
                .as_str()
                .unwrap_or("Pull Request");
            let url = v["pull_request"]["html_url"].as_str().unwrap_or("");
            format!("🔀 **[{repo}]** PR #{num} **{action}**: **{title}**\n{url}")
        }
        "issues" => {
            let action = v["action"].as_str().unwrap_or("updated");
            let num = v["issue"]["number"].as_i64().unwrap_or(0);
            let title = v["issue"]["title"].as_str().unwrap_or("Issue");
            let url = v["issue"]["html_url"].as_str().unwrap_or("");
            format!("🐛 **[{repo}]** Issue #{num} **{action}**: **{title}**\n{url}")
        }
        "release" => {
            let tag = v["release"]["tag_name"].as_str().unwrap_or("release");
            let name = v["release"]["name"].as_str().unwrap_or(tag);
            let url = v["release"]["html_url"].as_str().unwrap_or("");
            format!("🚀 **[{repo}]** New Release **{name}** (`{tag}`)\n{url}")
        }
        _ => return None,
    };
    Some((text, sender))
}

pub async fn execute_webhook(
    State(s): State<AppState>,
    Path((webhook_id, provided_token)): Path<(String, String)>,
    headers: HeaderMap,
    Json(raw_json): Json<Value>,
) -> ApiResult<Json<crate::api::MessageOut>> {
    #[derive(sqlx::FromRow)]
    struct WhRow {
        id: String,
        guild_id: String,
        channel_id: String,
        bot_user_id: String,
        name: String,
        avatar_url: Option<String>,
        token_hash: String,
        is_encrypted: i64,
    }

    let row: Option<WhRow> = sqlx::query_as(
        "SELECT w.id, w.guild_id, w.channel_id, w.bot_user_id, w.name, w.avatar_url, w.token_hash, g.is_encrypted
         FROM channel_webhooks w
         JOIN guilds g ON g.id = w.guild_id
         WHERE w.id = ?",
    )
    .bind(&webhook_id)
    .fetch_optional(&s.db)
    .await?;
    let wh = row.ok_or(ApiError::NotFound)?;

    // Rate-limit webhook execution per webhook ID.
    s.action_limiter.check_message(&format!("wh:{}", wh.id))?;

    let provided_hash = hash_bot_token(provided_token.trim());
    if provided_hash != wh.token_hash {
        return Err(ApiError::Unauthorized);
    }
    if wh.is_encrypted != 0 {
        return Err(ApiError::BadRequest(
            "webhooks are disabled in Post-Quantum E2EE servers",
        ));
    }

    // Detect GitHub `X-GitHub-Event` header automatically, or parse Stoat/Discord/Slack JSON!
    let gh_event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|e| !e.is_empty());

    let (mut content, override_name, override_avatar, override_color) = if let Some(ev) = gh_event {
        let Some((formatted, gh_sender)) = format_github_event(ev, &raw_json) else {
            return Err(ApiError::BadRequest(
                "unsupported or empty GitHub webhook event",
            ));
        };
        let sender_av = raw_json["sender"]["avatar_url"]
            .as_str()
            .map(str::to_string);
        (formatted, gh_sender, sender_av, None)
    } else {
        let payload: WebhookExecPayload = serde_json::from_value(raw_json)
            .map_err(|_| ApiError::BadRequest("invalid webhook JSON payload"))?;

        let mut parts: Vec<String> = Vec::new();
        if let Some(c) = payload.content.or(payload.text) {
            let t = c.trim();
            if !t.is_empty() {
                parts.push(t.to_string());
            }
        }
        for emb in payload.embeds.iter().take(5) {
            let mut block = Vec::new();
            match (emb.title.as_deref(), emb.url.as_deref()) {
                (Some(t), Some(u)) if !t.trim().is_empty() => {
                    block.push(format!("**{}** ({})", t.trim(), u.trim()));
                }
                (Some(t), _) if !t.trim().is_empty() => {
                    block.push(format!("**{}**", t.trim()));
                }
                _ => {}
            }
            if let Some(desc) = emb
                .description
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
            {
                block.push(desc.to_string());
            }
            for f in emb.fields.iter().take(8) {
                let fnm = f.name.trim();
                let fvl = f.value.trim();
                if !fnm.is_empty() && !fvl.is_empty() {
                    block.push(format!("**{fnm}:** {fvl}"));
                }
            }
            if !block.is_empty() {
                let quoted = block
                    .join("\n")
                    .lines()
                    .map(|l| format!("> {l}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                parts.push(quoted);
            }
        }
        let m_in = payload.masquerade.unwrap_or_default();
        (
            parts.join("\n\n"),
            m_in.name.or(payload.username),
            m_in.avatar.or(payload.avatar_url),
            m_in.color,
        )
    };

    content = content.trim().chars().take(4000).collect();
    if content.is_empty() {
        return Err(ApiError::BadRequest(
            "webhook message content must not be empty",
        ));
    }

    let masq = validate_masquerade(Some(&MasqueradeIn {
        name: Some(override_name.unwrap_or_else(|| wh.name.clone())),
        avatar: override_avatar.or_else(|| wh.avatar_url.clone()),
        color: override_color,
    }))?;

    // Note: webhooks do not trigger `@everyone` mass-pings by default to prevent external spam abuse.
    let resolved_mentions =
        crate::parser::resolve_guild_mentions(&s, &wh.guild_id, &content).await?;
    let mentions_json = serde_json::to_string(&resolved_mentions.mentioned_user_ids)
        .unwrap_or_else(|_| "[]".to_string());

    let id = new_id();
    let created_at = now();
    sqlx::query(
        "INSERT INTO messages
         (id, channel_id, author_id, content, created_at, mentions_json, mentions_everyone,
          webhook_id, masquerade_name, masquerade_avatar, masquerade_color)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&wh.channel_id)
    .bind(&wh.bot_user_id)
    .bind(&content)
    .bind(created_at)
    .bind(&mentions_json)
    .bind(&wh.id)
    .bind(masq.as_ref().and_then(|m| m.name.as_deref()))
    .bind(masq.as_ref().and_then(|m| m.avatar.as_deref()))
    .bind(masq.as_ref().and_then(|m| m.color.as_deref()))
    .execute(&s.db)
    .await?;

    let display_author = masq
        .as_ref()
        .and_then(|m| m.name.clone())
        .unwrap_or_else(|| wh.name.clone());

    let msg = crate::api::MessageOut {
        id,
        channel_id: wh.channel_id.clone(),
        author_id: wh.bot_user_id.clone(),
        author: display_author,
        author_avatar_updated_at: None,
        author_is_bot: true,
        webhook_id: Some(wh.id.clone()),
        masquerade: masq,
        content,
        created_at,
        edited_at: None,
        pinned_at: None,
        thread_id: None,
        thread_count: 0,
        attachment: None,
        attachments: Vec::new(),
        reply_to: None,
        reactions: Vec::new(),
        legacy_plaintext: false,
        encryption_version: 0,
        e2ee_epoch: None,
        sender_device_id: None,
    };

    crate::unreads::mark_sent(&s, &msg.author_id, "channel", &msg.channel_id, &msg.id).await;
    crate::api::broadcast_new_message(&s, &wh.guild_id, &msg, &resolved_mentions).await;
    s.push.channel(
        &wh.guild_id,
        &msg.channel_id,
        &msg.author_id,
        &msg.id,
        resolved_mentions,
    );
    Ok(Json(msg))
}
