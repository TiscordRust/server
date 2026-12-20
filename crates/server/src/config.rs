use std::env;

pub(crate) fn outbound_tls_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[derive(Clone)]
pub struct Config {
    pub bind: String,
    /// Trusted origins for challenge signing, configured independently of request headers.
    pub key_origins: Vec<String>,
    /// Allowed CORS origins (`TISCORD_CORS_ORIGINS`), defaulting to `key_origins` + Tauri desktop origins.
    pub cors_origins: Vec<String>,
    pub database_url: String,
    pub jwt_secret: String,
    /// Optional dedicated TOTP encryption key (`TISCORD_TOTP_KEY`). Falls back to `jwt_secret` if unset.
    pub totp_key: Option<String>,
    /// Reverse proxy IPs trusted to supply `X-Forwarded-For` (defaults to loopback `127.0.0.1` / `::1`).
    pub trusted_proxies: Vec<std::net::IpAddr>,
    pub media: crate::media::Registry,
    pub web_dir: String,
    pub upload_dir: String,
    /// When true, a fresh deployment with zero guilds automatically seeds the default
    /// `Squad` Primary Hub Server (with bundled icon/banner, roles, categories, channels & guides).
    pub seed_default_guild: bool,
    /// Optional node identity metadata for Sovereign Multi-Node deployments (e.g. "Iran Node", "Tehran", "IR").
    pub node_name: Option<String>,
    pub node_region: Option<String>,
    pub node_country: Option<String>,
}

fn is_core() -> bool {
    env::var("TISCORD_ROLE").as_deref() == Ok("core")
}

pub fn media_mode() -> String {
    env::var("TISCORD_MEDIA_MODE").unwrap_or_else(|_| {
        if is_core() {
            "external".into()
        } else {
            "local".into()
        }
    })
}

fn ws_to_http(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = url.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        url.to_string()
    }
}

impl Config {
    pub fn from_env() -> Self {
        let get = |k: &str, d: &str| env::var(k).unwrap_or_else(|_| d.to_string());
        let livekit_url = get("LIVEKIT_URL", "ws://localhost:7880");
        let livekit_http_url = env::var("LIVEKIT_HTTP_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| ws_to_http(&livekit_url));
        let opt = |k: &str| {
            env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let key_origins: Vec<String> = opt("TISCORD_PUBLIC_URL")
            .or_else(|| opt("TISCORD_DOMAIN").map(|host| format!("https://{host}")))
            .unwrap_or_else(|| "http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173,http://127.0.0.1:5173".into())
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let cors_origins: Vec<String> = if let Some(raw) = opt("TISCORD_CORS_ORIGINS") {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('/').to_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            let mut list = key_origins.clone();
            if let Some(web) = opt("TISCORD_WEB_ORIGIN")
                && crate::media::valid_origin(&web, "https")
                && let Ok(parsed) = url::Url::parse(&web)
            {
                list.push(parsed.origin().ascii_serialization());
            }
            for desktop_origin in [
                "tauri://localhost",
                "http://tauri.localhost",
                "https://tauri.localhost",
            ] {
                if !list.iter().any(|o| o == desktop_origin) {
                    list.push(desktop_origin.to_string());
                }
            }
            list
        };
        Self {
            key_origins,
            cors_origins,
            bind: get("TISCORD_BIND", "0.0.0.0:8080"),
            database_url: get("DATABASE_URL", "sqlite://tiscord.db?mode=rwc"),
            jwt_secret: get("TISCORD_JWT_SECRET", "dev-secret-change-me"),
            totp_key: opt("TISCORD_TOTP_KEY"),
            trusted_proxies: opt("TISCORD_TRUSTED_PROXIES")
                .map(|raw| {
                    raw.split(',')
                        .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok())
                        .collect()
                })
                .unwrap_or_else(|| {
                    vec![
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                    ]
                }),
            media: crate::media::Registry::new(
                livekit_url,
                livekit_http_url,
                get("LIVEKIT_API_KEY", "devkey"),
                get("LIVEKIT_API_SECRET", "devsecretdevsecretdevsecretdevsecret"),
                opt("TISCORD_NODE_REGION").unwrap_or_else(|| "local".into()),
            ),
            web_dir: get(
                "TISCORD_WEB_DIR",
                if is_core() {
                    ""
                } else {
                    "../client/apps/ui/dist"
                },
            ),
            upload_dir: get("TISCORD_UPLOAD_DIR", "uploads"),
            seed_default_guild: env::var("TISCORD_SEED_DEFAULT_GUILD")
                .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
                .unwrap_or(true),
            node_name: opt("TISCORD_NODE_NAME"),
            node_region: opt("TISCORD_NODE_REGION"),
            node_country: opt("TISCORD_NODE_COUNTRY"),
        }
    }
}
