//! Encrypted runtime configuration store for the Superadmin panel.
//!
//! Lets installation owners inspect and override `.env` settings directly from
//! `/admin/` without SSHing into the Linux host. Live settings (node identity and observability)
//! take effect immediately; startup-bound settings are persisted encrypted and
//! can be exported as a `.env` snippet for `deploy/.env` + restart.
use crate::{
    AppState,
    admin::{self, PanelUser},
    error::{ApiError, ApiResult},
    now,
};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::collections::HashMap;
use tiscord_crypto::{
    aes256gcm_decrypt, aes256gcm_encrypt, b64u_decode, b64u_encode, hkdf_sha256_32, random_bytes,
};

const MAX_VALUE_LEN: usize = 256 * 1024; // 256 KiB

#[derive(Clone, Copy)]
pub struct SettingSpec {
    pub key: &'static str,
    pub category: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    /// text | secret | multiline | urls | number | bool | readonly
    pub kind: &'static str,
    pub is_secret: bool,
    pub live: bool,
    pub default_val: &'static str,
}

pub const SPECS: &[SettingSpec] = &[
    // --- Node Identity & Network ---
    SettingSpec {
        key: "TISCORD_NODE_NAME",
        category: "identity",
        label: "Node Display Name",
        description: "Public name shown in Node Manager and server rail badges. Live-synced with node settings.",
        kind: "text",
        is_secret: false,
        live: true,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_NODE_REGION",
        category: "identity",
        label: "Node Region",
        description: "Geographic city or region label (e.g. Tehran, Frankfurt). Live-synced with node settings.",
        kind: "text",
        is_secret: false,
        live: true,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_NODE_COUNTRY",
        category: "identity",
        label: "Node Country Code (ISO-2)",
        description: "Two-letter country code (e.g. IR, DE, NL). Live-synced with node settings.",
        kind: "text",
        is_secret: false,
        live: true,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_PUBLIC_URL",
        category: "identity",
        label: "Public Browser Origins",
        description: "Trusted HTTPS origins for key-based login (one per line or comma-separated). Requires restart.",
        kind: "urls",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_CORS_ORIGINS",
        category: "identity",
        label: "CORS Allowed Origins",
        description: "Custom CORS origins (defaults to public URL + Tauri desktop origins). Requires restart.",
        kind: "urls",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_TRUSTED_PROXIES",
        category: "identity",
        label: "Trusted Reverse Proxy IPs",
        description: "Comma-separated IP addresses allowed to supply X-Forwarded-For (default: 127.0.0.1,::1). Requires restart.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "127.0.0.1,::1",
    },
    SettingSpec {
        key: "TISCORD_DOMAIN",
        category: "identity",
        label: "Primary Domain",
        description: "Public domain used by Caddy/TLS and default key-auth origin (e.g. chat.example.com). Export to .env + restart.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "LIVEKIT_DOMAIN",
        category: "identity",
        label: "LiveKit Domain",
        description: "Public domain used by Caddy/TLS for LiveKit WebRTC signaling (e.g. lk.example.com). Export to .env + restart.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_SEED_DEFAULT_GUILD",
        category: "identity",
        label: "Seed Default Hub on Empty DB",
        description: "Create the default Squad Primary Hub Server on fresh empty databases.",
        kind: "bool",
        is_secret: false,
        live: false,
        default_val: "true",
    },
    // --- Voice, LiveKit & Screen Share ---
    SettingSpec {
        key: "LIVEKIT_URL",
        category: "voice",
        label: "LiveKit Public URL",
        description: "Public wss:// origin. In external mode save all four LiveKit settings here and restart the API. Local deployments require .env + restart.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "ws://localhost:7880",
    },
    SettingSpec {
        key: "LIVEKIT_HTTP_URL",
        category: "voice",
        label: "LiveKit Internal HTTP URL",
        description: "RoomService origin. External mode requires https:// and a trusted certificate.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "http://127.0.0.1:7880",
    },
    SettingSpec {
        key: "LIVEKIT_API_KEY",
        category: "voice",
        label: "LiveKit API Key",
        description: "Key issued by the selected LiveKit host.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "devkey",
    },
    SettingSpec {
        key: "LIVEKIT_API_SECRET",
        category: "voice",
        label: "LiveKit API Secret",
        description: "Matching secret, stored encrypted. External mode requires at least 32 characters.",
        kind: "secret",
        is_secret: true,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_HBBR_PORT",
        category: "voice",
        label: "RustDesk hbbr Port",
        description: "Private loopback WebSocket port for RustDesk screen sharing relay. Export to .env + restart.",
        kind: "number",
        is_secret: false,
        live: false,
        default_val: "21119",
    },
    SettingSpec {
        key: "TISCORD_HBBR_WS",
        category: "voice",
        label: "RustDesk hbbr WS Address",
        description: "Override socket address for internal RustDesk relay proxy (e.g. 127.0.0.1:21119). Export to .env + restart.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "",
    },
    // --- Auth, Push & Observability ---
    SettingSpec {
        key: "TISCORD_METRICS_TOKEN",
        category: "observability",
        label: "Prometheus Metrics Bearer Token",
        description: "Protects /metrics for remote Prometheus scrapers. When empty, /metrics is restricted to loopback only. Hot-applied immediately.",
        kind: "secret",
        is_secret: true,
        live: true,
        default_val: "",
    },
    SettingSpec {
        key: "OTEL_EXPORTER_OTLP_ENDPOINT",
        category: "observability",
        label: "OTLP Tracing Endpoint",
        description: "OpenTelemetry HTTP/JSON base URL for span export (e.g. http://otel-collector:4318). Hot-applied immediately.",
        kind: "text",
        is_secret: false,
        live: true,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_VAPID_SUBJECT",
        category: "observability",
        label: "Web Push VAPID Subject",
        description: "Contact mailto: or https:// URL for browser push notifications. Requires restart.",
        kind: "text",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_OIDC_PROVIDERS",
        category: "observability",
        label: "OIDC / SSO Providers (JSON)",
        description: "JSON array of external OIDC identity providers (may contain client_secret). Export to .env + restart.",
        kind: "multiline",
        is_secret: true,
        live: false,
        default_val: "",
    },
    // --- Read-only System / Boot Variables ---
    SettingSpec {
        key: "TISCORD_ROLE",
        category: "system",
        label: "Deployment Role",
        description: "Host role (standalone, primary, edge, hybrid, replica). Managed by host installer.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "standalone",
    },
    SettingSpec {
        key: "TISCORD_BIND",
        category: "system",
        label: "HTTP Bind Address",
        description: "TCP listener address for the API server.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "0.0.0.0:8080",
    },
    SettingSpec {
        key: "DATABASE_URL",
        category: "system",
        label: "SQLite Database URL",
        description: "Primary database path used by this server.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "sqlite://tiscord.db?mode=rwc",
    },
    SettingSpec {
        key: "TISCORD_WEB_DIR",
        category: "system",
        label: "Web UI Directory",
        description: "Static web app directory served by tiscord-server.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "../client/apps/ui/dist",
    },
    SettingSpec {
        key: "TISCORD_UPLOAD_DIR",
        category: "system",
        label: "Uploads Directory",
        description: "Persistent storage path for user attachments and media.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "uploads",
    },
    SettingSpec {
        key: "TISCORD_JWT_SECRET",
        category: "system",
        label: "JWT Signing Secret",
        description: "Rotate only via deploy/.env + host restart (invalidates all user tokens).",
        kind: "readonly",
        is_secret: true,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_TOTP_KEY",
        category: "system",
        label: "TOTP & Config Encryption Key",
        description: "Optional dedicated AES-256-GCM wrapping key (defaults to TISCORD_JWT_SECRET).",
        kind: "readonly",
        is_secret: true,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_PEER_KEY_FILE",
        category: "system",
        label: "Peer Authority Key File",
        description: "Path to Ed25519 peer authority key for Edge/Hybrid enrollment.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_MEDIA_REGISTRY",
        category: "system",
        label: "Media Registry File",
        description: "Optional JSON/TOML path defining regional LiveKit backends.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_PRIMARY_GUILD",
        category: "system",
        label: "Primary Hub Env Override",
        description: "When set in .env, locks Primary Hub selection on boot.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "",
    },
    SettingSpec {
        key: "TISCORD_INSTANCE_OWNER",
        category: "system",
        label: "Instance Owner Env Override",
        description: "When set in .env, locks Installation Owner on boot.",
        kind: "readonly",
        is_secret: false,
        live: false,
        default_val: "",
    },
];

pub fn find_spec(key: &str) -> Option<&'static SettingSpec> {
    SPECS.iter().find(|s| s.key == key)
}

pub(crate) fn wrap_secret(config: &crate::config::Config) -> &str {
    config.totp_key.as_deref().unwrap_or(&config.jwt_secret)
}

fn derive_key(secret: &str) -> Result<[u8; 32], &'static str> {
    hkdf_sha256_32(
        secret.as_bytes(),
        b"tiscord-runtime-config-salt-v1",
        b"tiscord-runtime-config-aes256gcm-v1",
    )
    .map_err(|_| "failed to derive runtime config key")
}

pub(crate) fn seal(secret: &str, key_name: &str, plaintext: &str) -> ApiResult<(String, String)> {
    let key = derive_key(secret).map_err(|e| ApiError::Internal(e.to_string()))?;
    let nonce = random_bytes::<12>().map_err(|_| ApiError::Internal("rng failed".into()))?;
    let ct = aes256gcm_encrypt(&key, &nonce, key_name.as_bytes(), plaintext.as_bytes())
        .map_err(|_| ApiError::Internal("config encrypt failed".into()))?;
    Ok((b64u_encode(&ct), b64u_encode(&nonce)))
}

pub(crate) fn open(secret: &str, key_name: &str, ct_b64: &str, nonce_b64: &str) -> Option<String> {
    let key = derive_key(secret).ok()?;
    let ct = b64u_decode(ct_b64).ok()?;
    let nonce_vec = b64u_decode(nonce_b64).ok()?;
    let nonce: [u8; 12] = nonce_vec.try_into().ok()?;
    let plain = aes256gcm_decrypt(&key, &nonce, key_name.as_bytes(), &ct).ok()?;
    String::from_utf8(plain).ok()
}

pub async fn load_overrides(
    db: &SqlitePool,
    config: &crate::config::Config,
) -> ApiResult<HashMap<String, (String, String, i64)>> {
    let rows: Vec<(String, String, String, String, i64)> =
        sqlx::query_as("SELECT key, value_ct, nonce, updated_by, updated_at FROM runtime_settings")
            .fetch_all(db)
            .await?;
    let secret = wrap_secret(config);
    let mut out = HashMap::new();
    for (k, ct, nonce, by, at) in rows {
        if let Some(val) = open(secret, &k, &ct, &nonce) {
            out.insert(k, (val, by, at));
        }
    }
    Ok(out)
}

fn env_val(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn effective_value(
    key: &str,
    overrides: &HashMap<String, (String, String, i64)>,
) -> Option<String> {
    if let Some((v, _, _)) = overrides.get(key) {
        return Some(v.clone()).filter(|s| !s.is_empty());
    }
    env_val(key)
}

fn split_urls(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn validate_and_normalize(spec: &SettingSpec, raw: &str) -> ApiResult<String> {
    if raw.len() > MAX_VALUE_LEN {
        return Err(ApiError::BadRequestMsg(format!(
            "{} exceeds maximum size of {} bytes",
            spec.key, MAX_VALUE_LEN
        )));
    }
    match spec.key {
        "TISCORD_PUBLIC_URL" | "TISCORD_CORS_ORIGINS" => {
            let urls = split_urls(raw);
            for u in &urls {
                let valid = if spec.key == "TISCORD_CORS_ORIGINS" {
                    u.starts_with("https://")
                        || u.starts_with("http://")
                        || u.starts_with("tauri://")
                } else {
                    u.starts_with("https://") || u.starts_with("http://")
                };
                if !valid {
                    return Err(ApiError::BadRequestMsg(format!(
                        "{}: invalid URL '{u}' (must start with http:// or https://)",
                        spec.key
                    )));
                }
            }
            Ok(urls.join(","))
        }
        "TISCORD_HBBR_PORT" => {
            let n: u16 = raw
                .trim()
                .parse()
                .map_err(|_| ApiError::BadRequest("port must be between 1 and 65535"))?;
            if n == 0 {
                return Err(ApiError::BadRequest("port must be between 1 and 65535"));
            }
            Ok(n.to_string())
        }
        "TISCORD_NODE_COUNTRY" => {
            let cleaned: String = raw
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphabetic())
                .collect::<String>()
                .to_ascii_uppercase();
            if !cleaned.is_empty() && cleaned.len() != 2 {
                return Err(ApiError::BadRequest(
                    "country code must be 2 ASCII letters (e.g. IR, DE)",
                ));
            }
            Ok(cleaned)
        }
        "TISCORD_SEED_DEFAULT_GUILD" => {
            let lower = raw.trim().to_ascii_lowercase();
            match lower.as_str() {
                "true" | "1" | "yes" => Ok("true".into()),
                "false" | "0" | "no" => Ok("false".into()),
                _ => Err(ApiError::BadRequest("must be true or false")),
            }
        }
        "TISCORD_OIDC_PROVIDERS" => {
            let t = raw.trim();
            if t.is_empty() {
                return Ok(String::new());
            }
            let parsed: Value = serde_json::from_str(t)
                .map_err(|_| ApiError::BadRequest("TISCORD_OIDC_PROVIDERS must be valid JSON"))?;
            if !parsed.is_array() {
                return Err(ApiError::BadRequest(
                    "TISCORD_OIDC_PROVIDERS must be a JSON array",
                ));
            }
            Ok(t.to_string())
        }
        _ => {
            if spec.kind == "multiline" {
                Ok(raw.trim().to_string())
            } else {
                let cleaned: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
                Ok(cleaned)
            }
        }
    }
}

/// Applies all hot-reloadable panel overrides (falling back to env/defaults)
/// to `Observability`, and node identity columns.
pub async fn apply_all(s: &AppState) -> ApiResult<()> {
    let overrides = load_overrides(&s.db, &s.config).await?;

    let otel = effective_value("OTEL_EXPORTER_OTLP_ENDPOINT", &overrides);
    let metrics_tok = effective_value("TISCORD_METRICS_TOKEN", &overrides);
    s.obs.apply_runtime_config(otel, metrics_tok);

    // Sync node identity fields into app_settings if overridden by panel.
    for (key, sql, max_len) in [
        (
            "TISCORD_NODE_NAME",
            "UPDATE app_settings SET node_name=?, updated_at=? WHERE id=1",
            64,
        ),
        (
            "TISCORD_NODE_REGION",
            "UPDATE app_settings SET node_region=?, updated_at=? WHERE id=1",
            64,
        ),
        (
            "TISCORD_NODE_COUNTRY",
            "UPDATE app_settings SET node_country=?, updated_at=? WHERE id=1",
            2,
        ),
    ] {
        if let Some((val, _, _)) = overrides.get(key) {
            let trimmed: String = val.chars().take(max_len).collect();
            sqlx::query(sql)
                .bind(&trimmed)
                .bind(now())
                .execute(&s.db)
                .await?;
        }
    }
    Ok(())
}

/// Returns the full safe metadata view of all managed settings (secrets are NEVER returned).
pub async fn list_view(s: &AppState) -> ApiResult<Value> {
    let overrides = load_overrides(&s.db, &s.config).await?;
    let mut items = Vec::with_capacity(SPECS.len());
    let mut panel_count = 0usize;
    let external = crate::config::media_mode() == "external";
    let mut restart_pending = Vec::new();

    for spec in SPECS {
        let ov = overrides.get(spec.key);
        let has_panel = ov.is_some();
        let ev = env_val(spec.key);
        let has_env = ev.is_some();
        if has_panel {
            panel_count += 1;
            if !spec.live {
                restart_pending.push(spec.key);
            }
        }
        let source = if has_panel {
            "panel"
        } else if has_env {
            "env"
        } else {
            "default"
        };
        let eff = ov
            .map(|(v, _, _)| v.clone())
            .or(ev.clone())
            .filter(|v| !v.is_empty());
        let is_set = eff.is_some();

        let external_key = external && crate::media::EXTERNAL_KEYS.contains(&spec.key);
        let safe_value = if spec.is_secret || (external_key && !is_set) {
            String::new()
        } else if let Some(v) = eff.as_deref() {
            v.to_string()
        } else {
            spec.default_val.to_string()
        };

        let mut meta = json!({});
        if spec.key == "TISCORD_JWT_SECRET" {
            meta = json!({
                "secure": s.config.jwt_secret != "dev-secret-change-me" && s.config.jwt_secret.len() >= 16
            });
        } else if spec.key == "TISCORD_TOTP_KEY" {
            meta = json!({
                "dedicated": s.config.totp_key.is_some()
            });
        }

        items.push(json!({
            "key": spec.key,
            "category": spec.category,
            "label": spec.label,
            "description": spec.description,
            "kind": spec.kind,
            "is_secret": spec.is_secret,
            "live": spec.live,
            "default": if spec.is_secret || external_key { "" } else { spec.default_val },
            "value": safe_value,
            "is_set": is_set,
            "source": source,
            "has_panel_override": has_panel,
            "has_env": has_env,
            "updated_at": ov.map(|(_, _, at)| *at),
            "meta": meta,
        }));
    }

    Ok(json!({
        "settings": items,
        "external_voice_keys": if external { &crate::media::EXTERNAL_KEYS[..] } else { &[] },
        "panel_override_count": panel_count,
        "restart_pending_keys": restart_pending,
        "encryption": if s.config.totp_key.is_some() { "TISCORD_TOTP_KEY (AES-256-GCM)" } else { "TISCORD_JWT_SECRET (AES-256-GCM)" },
    }))
}

pub async fn upsert_values(
    s: &AppState,
    actor: &PanelUser,
    values: &HashMap<String, String>,
) -> ApiResult<Vec<String>> {
    if values.is_empty() {
        return Err(ApiError::BadRequest("no settings provided"));
    }
    let secret = wrap_secret(&s.config);
    if crate::config::media_mode() == "external"
        && crate::media::EXTERNAL_KEYS
            .iter()
            .any(|key| values.contains_key(*key))
    {
        let fields = crate::media::EXTERNAL_KEYS.map(|key| {
            values
                .get(key)
                .map(|v| v.trim().to_owned())
                .unwrap_or_default()
        });
        if !crate::media::Registry::external(fields, String::new())
            .default
            .is_active()
        {
            return Err(ApiError::BadRequest(
                "Save all four LiveKit settings together. Use wss://, https://, a non-development key and a secret of at least 32 characters.",
            ));
        }
    }
    let mut updated_keys = Vec::new();
    let mut audit_changes = serde_json::Map::new();
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;

    for (key, raw_val) in values {
        let Some(spec) = find_spec(key) else {
            return Err(ApiError::BadRequestMsg(format!(
                "unknown setting key: {key}"
            )));
        };
        if spec.kind == "readonly" {
            return Err(ApiError::Forbidden(
                "this setting is read-only and managed by host boot config",
            ));
        }
        let normalized = validate_and_normalize(spec, raw_val)?;
        if normalized.is_empty() && spec.is_secret {
            // Explicit clear of secret key removes the panel override cleanly.
            sqlx::query("DELETE FROM runtime_settings WHERE key=?")
                .bind(spec.key)
                .execute(&mut *tx)
                .await?;
            audit_changes.insert(spec.key.into(), json!("[cleared]"));
            updated_keys.push(spec.key.to_string());
            continue;
        }
        let (ct, nonce) = seal(secret, spec.key, &normalized)?;
        sqlx::query(
            "INSERT INTO runtime_settings(key, value_ct, nonce, is_secret, updated_by, updated_at)
             VALUES (?,?,?,?,?,?)
             ON CONFLICT(key) DO UPDATE SET
                value_ct=excluded.value_ct,
                nonce=excluded.nonce,
                is_secret=excluded.is_secret,
                updated_by=excluded.updated_by,
                updated_at=excluded.updated_at",
        )
        .bind(spec.key)
        .bind(&ct)
        .bind(&nonce)
        .bind(if spec.is_secret { 1i64 } else { 0i64 })
        .bind(&actor.id)
        .bind(now())
        .execute(&mut *tx)
        .await?;

        if spec.is_secret {
            audit_changes.insert(
                spec.key.into(),
                json!({ "redacted": true, "is_set": !normalized.is_empty(), "bytes": normalized.len() }),
            );
        } else {
            audit_changes.insert(spec.key.into(), json!(normalized));
        }
        updated_keys.push(spec.key.to_string());
    }

    admin::record(
        &mut tx,
        actor,
        "config.update",
        "runtime_settings",
        json!({ "keys": updated_keys, "values": audit_changes }),
    )
    .await?;
    tx.commit().await?;

    apply_all(s).await?;
    Ok(updated_keys)
}

pub async fn reset_key(s: &AppState, actor: &PanelUser, key: &str) -> ApiResult<()> {
    let Some(spec) = find_spec(key) else {
        return Err(ApiError::NotFound);
    };
    if spec.kind == "readonly" {
        return Err(ApiError::Forbidden("cannot reset read-only key"));
    }
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM runtime_settings WHERE key=?")
        .bind(spec.key)
        .execute(&mut *tx)
        .await?;
    admin::record(
        &mut tx,
        actor,
        "config.reset",
        spec.key,
        json!({ "fallback": if env_val(spec.key).is_some() { "env" } else { "default" } }),
    )
    .await?;
    tx.commit().await?;
    apply_all(s).await?;
    Ok(())
}

/// Generates a copy-pasteable `.env` block containing all panel-managed overrides.
pub async fn export_env(s: &AppState) -> ApiResult<String> {
    let overrides = load_overrides(&s.db, &s.config).await?;
    let mut lines = vec![
        "# Exported from Tiscord Superadmin Panel".to_string(),
        "# Merge into /opt/tiscord/deploy/.env and restart tiscord-server for non-live settings."
            .to_string(),
        String::new(),
    ];
    for spec in SPECS {
        if let Some((val, _, _)) = overrides.get(spec.key) {
            if val.is_empty() {
                continue;
            }
            let escaped = val.replace('\n', " ").replace('\r', "");
            if escaped.contains(' ')
                || escaped.contains('#')
                || escaped.contains(';')
                || escaped.contains('=')
            {
                lines.push(format!("{}=\"{}\"", spec.key, escaped.replace('"', "\\\"")));
            } else {
                lines.push(format!("{}={}", spec.key, escaped));
            }
        }
    }
    if lines.len() == 3 {
        lines.push("# No panel overrides stored yet.".to_string());
    }
    Ok(lines.join("\n") + "\n")
}

/// Compute recursive size of a directory up to a bounded file count to stay fast.
async fn dir_size_bounded(root: &std::path::Path, max_files: usize) -> (usize, u64) {
    let mut stack = vec![root.to_path_buf()];
    let mut files = 0usize;
    let mut bytes = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            if files >= max_files {
                return (files, bytes);
            }
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            if meta.is_file() {
                files += 1;
                bytes = bytes.saturating_add(meta.len());
            } else if meta.is_dir() && stack.len() < 128 {
                stack.push(entry.path());
            }
        }
    }
    (files, bytes)
}

pub async fn system_diagnostics(s: &AppState) -> ApiResult<Value> {
    let users_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_bot=0")
        .fetch_one(&s.db)
        .await?;
    let bots_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_bot=1")
        .fetch_one(&s.db)
        .await?;
    let guilds_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM guilds")
        .fetch_one(&s.db)
        .await?;
    let channels_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channels")
        .fetch_one(&s.db)
        .await?;
    let messages_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&s.db)
        .await?;
    let override_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM runtime_settings")
        .fetch_one(&s.db)
        .await?;

    let db_path = s
        .config
        .database_url
        .strip_prefix("sqlite://")
        .unwrap_or(&s.config.database_url)
        .split('?')
        .next()
        .unwrap_or("");
    let db_size_bytes = tokio::fs::metadata(db_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let wal_size_bytes = tokio::fs::metadata(format!("{db_path}-wal"))
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    let (upload_files, upload_bytes) =
        dir_size_bounded(std::path::Path::new(&s.config.upload_dir), 10_000).await;

    // Best-effort Linux /proc host stats.
    let mut os_mem_total: Option<u64> = None;
    let mut os_mem_avail: Option<u64> = None;
    if let Ok(meminfo) = tokio::fs::read_to_string("/proc/meminfo").await {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                os_mem_total = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                os_mem_avail = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024);
            }
        }
    }
    let os_load: Option<String> = tokio::fs::read_to_string("/proc/loadavg")
        .await
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "));
    let os_uptime_secs: Option<u64> = tokio::fs::read_to_string("/proc/uptime")
        .await
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|f| f as u64);

    let mut warnings = Vec::new();
    if s.config.jwt_secret == "dev-secret-change-me" {
        warnings.push("TISCORD_JWT_SECRET is using the insecure development default.");
    }
    if s.config.totp_key.is_none() {
        warnings.push("TISCORD_TOTP_KEY is unset; encrypting TOTP and runtime secrets with TISCORD_JWT_SECRET.");
    }
    if s.config.media.default.key == "devkey" {
        warnings.push("LIVEKIT_API_KEY is set to default 'devkey'.");
    }

    Ok(json!({
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "version": env!("CARGO_PKG_VERSION"),
        "role": std::env::var("TISCORD_ROLE").unwrap_or_else(|_| "standalone".into()),
        "bind": s.config.bind,
        "upload_dir": s.config.upload_dir,
        "counts": {
            "users": users_total,
            "bots": bots_total,
            "guilds": guilds_total,
            "channels": channels_total,
            "messages": messages_total,
            "runtime_overrides": override_count,
        },
        "storage": {
            "db_bytes": db_size_bytes,
            "wal_bytes": wal_size_bytes,
            "upload_files": upload_files,
            "upload_bytes": upload_bytes,
        },
        "host": {
            "mem_total_bytes": os_mem_total,
            "mem_avail_bytes": os_mem_avail,
            "load_avg": os_load,
            "uptime_secs": os_uptime_secs,
        },
        "warnings": warnings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_bind_setting_key_aad() {
        let (ct, nonce) = seal("secret-key", "LIVEKIT_API_SECRET", "SAPISID=123").unwrap();
        assert_eq!(
            open("secret-key", "LIVEKIT_API_SECRET", &ct, &nonce).as_deref(),
            Some("SAPISID=123")
        );
        assert!(open("secret-key", "TISCORD_METRICS_TOKEN", &ct, &nonce).is_none());
        assert!(open("wrong-secret", "LIVEKIT_API_SECRET", &ct, &nonce).is_none());
    }

    #[test]
    fn validation_enforces_url_and_numeric_bounds() {
        let inv = find_spec("TISCORD_CORS_ORIGINS").unwrap();
        assert_eq!(
            validate_and_normalize(inv, "https://inv1.example.com/\nhttps://inv2.example.com")
                .unwrap(),
            "https://inv1.example.com,https://inv2.example.com"
        );
        assert!(validate_and_normalize(inv, "ftp://bad.example.com").is_err());

        let cc = find_spec("TISCORD_NODE_COUNTRY").unwrap();
        assert_eq!(validate_and_normalize(cc, "ir").unwrap(), "IR");
        assert!(validate_and_normalize(cc, "IRAN").is_err());
    }
}
