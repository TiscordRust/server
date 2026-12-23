//! Zero-SPOF Unified Cryptographic Identity authentication (Ed25519 Domain-Bound Challenge-Response)
//! and Zero-Knowledge Encrypted Key Backup Vault (`/api/me/vault`).
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{Json, extract::State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tiscord_crypto::{
    auth_challenge_message, b64u_decode, b64u_encode, ed25519_verify, identity_fingerprint,
    random_bytes,
};

use crate::{
    AppState,
    auth::{AuthUser, ClientIp, create_session, hash_password, issue_token_with_session},
    error::{ApiError, ApiResult},
    new_id, now,
};

struct PendingChallenge {
    identity_pubkey: String,
    node_id: String,
    host: String,
    expires_at: i64,
}

const MAX_PENDING_CHALLENGES: usize = 4096;

#[derive(Clone, Default)]
pub struct ChallengeStore {
    inner: Arc<Mutex<HashMap<String, PendingChallenge>>>,
}

impl ChallengeStore {
    fn issue(
        &self,
        identity_pubkey: String,
        node_id: String,
        host: String,
    ) -> ApiResult<(String, i64)> {
        let nonce_bytes = random_bytes::<24>().map_err(|e| ApiError::Internal(e.to_string()))?;
        let nonce = b64u_encode(&nonce_bytes);
        let expires_at = now() + 120;
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cur = now();
        if map.len() > 1024 {
            map.retain(|_, v| v.expires_at > cur);
        }
        if map.len() >= MAX_PENDING_CHALLENGES {
            return Err(ApiError::TooManyRequests(
                "too many pending authentication challenges, try again shortly",
            ));
        }
        map.insert(
            nonce.clone(),
            PendingChallenge {
                identity_pubkey,
                node_id,
                host,
                expires_at,
            },
        );
        Ok((nonce, expires_at))
    }

    fn consume(&self, nonce: &str) -> Option<PendingChallenge> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(nonce)
    }
}

fn validate_ed25519_pubkey(b64: &str) -> ApiResult<(String, String)> {
    let raw =
        b64u_decode(b64).map_err(|_| ApiError::BadRequest("invalid identity_pubkey encoding"))?;
    if raw.len() != 32 {
        return Err(ApiError::BadRequest(
            "identity_pubkey must be a 32-byte Ed25519 key",
        ));
    }
    let norm = b64u_encode(&raw);
    let fp = identity_fingerprint(&raw);
    Ok((norm, fp))
}

fn sanitize_preferred_username(raw: Option<&str>, fp: &str) -> String {
    let cleaned: String = raw
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '.' || *c == '-')
        .take(28)
        .collect();
    if cleaned.len() >= 2 {
        cleaned
    } else {
        format!("user_{}", &fp[..8.min(fp.len())])
    }
}

#[derive(Deserialize)]
pub struct ChallengeBody {
    pub identity_pubkey: String,
    #[serde(default)]
    pub host: String,
}

#[derive(Serialize)]
pub struct ChallengeOut {
    pub nonce: String,
    pub node_id: String,
    pub host: String,
    pub expires_at: i64,
}

/// Step 1 of Zero-SPOF key login: issue a one-time domain-bound challenge nonce.
pub async fn issue_challenge(
    State(s): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<ChallengeBody>,
) -> ApiResult<Json<ChallengeOut>> {
    s.auth_limiter.check(&ip)?;
    let (norm_pk, _) = validate_ed25519_pubkey(&b.identity_pubkey)?;
    let node = crate::node_info::load_node_info(&s).await?;
    let host = b.host.trim().to_ascii_lowercase();
    if !s.config.key_origins.contains(&host) {
        return Err(ApiError::Forbidden(
            "unconfigured key origin; set TISCORD_PUBLIC_URL",
        ));
    }
    let (nonce, expires_at) = s
        .challenges
        .issue(norm_pk, node.node_id.clone(), host.clone())?;
    Ok(Json(ChallengeOut {
        nonce,
        node_id: node.node_id,
        host,
        expires_at,
    }))
}

#[derive(Deserialize)]
pub struct VerifyKeyAuthBody {
    pub identity_pubkey: String,
    pub nonce: String,
    pub signature: String,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub replace: bool,
}

#[derive(sqlx::FromRow)]
struct UserProfileRow {
    session_version: i64,
    id: String,
    username: String,
    status_text: Option<String>,
    avatar_updated_at: Option<i64>,
    presence_status: String,
    bio: Option<String>,
    banner_updated_at: Option<i64>,
}

/// Step 2 of Zero-SPOF key login: verify Ed25519 signature and log in (or auto-register if allowed).
pub async fn verify_key_auth(
    State(s): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(b): Json<VerifyKeyAuthBody>,
) -> ApiResult<Json<Value>> {
    s.auth_limiter.check(&ip)?;
    let (norm_pk, fp) = validate_ed25519_pubkey(&b.identity_pubkey)?;
    let ch = s
        .challenges
        .consume(b.nonce.trim())
        .ok_or(ApiError::Unauthorized)?;
    if ch.expires_at < now() || ch.identity_pubkey != norm_pk {
        return Err(ApiError::Unauthorized);
    }
    let msg = auth_challenge_message(&ch.node_id, &ch.host, b.nonce.trim(), ch.expires_at);
    ed25519_verify(&norm_pk, msg.as_bytes(), b.signature.trim())
        .map_err(|_| ApiError::Unauthorized)?;

    // Check if this Master Identity is already linked to a user on this node.
    let existing: Option<(String,)> =
        sqlx::query_as("SELECT user_id FROM user_identities WHERE identity_pubkey = ?")
            .bind(&norm_pk)
            .fetch_optional(&s.db)
            .await?;

    let (user_id, created) = if let Some((uid,)) = existing {
        crate::bots::ensure_human_caller(&s, &uid).await?;
        (uid, false)
    } else {
        let inst = crate::governance::load_instance_settings(&s).await?;
        if inst.registration_mode == "closed" {
            return Err(ApiError::Forbidden(
                "new registrations are currently closed on this node",
            ));
        }
        let base = sanitize_preferred_username(b.preferred_username.as_deref(), &fp);
        let uid = new_id();
        // Random unguessable password hash so key-only accounts cannot be password-guessed.
        let rand_pw =
            b64u_encode(&random_bytes::<32>().map_err(|e| ApiError::Internal(e.to_string()))?);
        let pw_hash = hash_password(rand_pw).await?;

        // Pick base username, or append short fingerprint suffix if already taken on this node.
        let mut chosen_name = base.clone();
        let taken: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM users WHERE username = ?")
            .bind(&chosen_name)
            .fetch_optional(&s.db)
            .await?;
        if taken.is_some() {
            let short_base: String = base.chars().take(24).collect();
            chosen_name = format!("{short_base}_{}", &fp[..6.min(fp.len())]);
        }

        let mut tx = s.db.begin().await?;
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(&uid)
        .bind(&chosen_name)
        .bind(&pw_hash)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(de) if de.is_unique_violation() => {
                ApiError::Conflict("username or identity key already registered")
            }
            other => other.into(),
        })?;
        sqlx::query(
            "INSERT INTO user_identities (user_id, identity_pubkey, fingerprint, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&uid)
        .bind(&norm_pk)
        .bind(&fp)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        crate::governance::on_user_registered(&s, &uid, &chosen_name).await;
        (uid, true)
    };

    let r: UserProfileRow = sqlx::query_as(
        "SELECT id, username, status_text, avatar_updated_at, presence_status, bio, banner_updated_at, session_version
         FROM users WHERE id = ?",
    )
    .bind(&user_id)
    .fetch_one(&s.db)
    .await?;

    let sid = create_session(&s.db, &r.id, None).await?;
    let token =
        issue_token_with_session(&s.config.jwt_secret, &r.id, r.session_version, Some(&sid))?;
    Ok(Json(json!({
        "token": token,
        "created": created,
        "user": {
            "id": r.id,
            "username": r.username,
            "status_text": r.status_text,
            "avatar_updated_at": r.avatar_updated_at,
            "presence_status": r.presence_status,
            "bio": r.bio,
            "banner_updated_at": r.banner_updated_at,
            "identity_pubkey": norm_pk,
            "fingerprint": fp,
        }
    })))
}

/// Link a Master Cryptographic Identity to an already-signed-in password account on this node.
pub async fn link_identity(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<VerifyKeyAuthBody>,
) -> ApiResult<Json<Value>> {
    crate::bots::ensure_human_caller(&s, &me).await?;
    let (norm_pk, fp) = validate_ed25519_pubkey(&b.identity_pubkey)?;
    let ch = s
        .challenges
        .consume(b.nonce.trim())
        .ok_or(ApiError::BadRequest("invalid or expired challenge"))?;
    if ch.expires_at < now() || ch.identity_pubkey != norm_pk {
        return Err(ApiError::BadRequest("challenge mismatch"));
    }
    let msg = auth_challenge_message(
        &ch.node_id,
        &format!("{}\nlink:{me}", ch.host),
        b.nonce.trim(),
        ch.expires_at,
    );
    ed25519_verify(&norm_pk, msg.as_bytes(), b.signature.trim())
        .map_err(|_| ApiError::Forbidden("invalid identity signature"))?;

    let cur: Option<(String,)> =
        sqlx::query_as("SELECT identity_pubkey FROM user_identities WHERE user_id = ?")
            .bind(&me)
            .fetch_optional(&s.db)
            .await?;
    if let Some((existing_pk,)) = cur {
        if existing_pk == norm_pk {
            return Ok(Json(
                json!({ "linked": true, "identity_pubkey": norm_pk, "fingerprint": fp }),
            ));
        }
        if !b.replace {
            return Err(ApiError::Conflict(
                "account already has a different cryptographic identity linked",
            ));
        }

        let owner_of_new: Option<(String,)> =
            sqlx::query_as("SELECT user_id FROM user_identities WHERE identity_pubkey = ?")
                .bind(&norm_pk)
                .fetch_optional(&s.db)
                .await?;
        if let Some((other_uid,)) = owner_of_new
            && other_uid != me
        {
            return Err(ApiError::Conflict(
                "this cryptographic identity is already linked to another user",
            ));
        }

        let ts = now();
        let mut tx = s.db.begin().await?;
        let revoked_ids: Vec<(String,)> =
            sqlx::query_as("SELECT id FROM user_devices WHERE user_id = ? AND revoked_at IS NULL")
                .bind(&me)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query(
            "UPDATE user_devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(ts)
        .bind(&me)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE user_identities SET identity_pubkey = ?, fingerprint = ?, created_at = ? WHERE user_id = ?",
        )
        .bind(&norm_pk)
        .bind(&fp)
        .bind(ts)
        .bind(&me)
        .execute(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(de) if de.is_unique_violation() => ApiError::Conflict(
                "this cryptographic identity is already linked to another user",
            ),
            other => other.into(),
        })?;
        // Remove any stale encrypted vault belonging to the previous identity.
        sqlx::query("DELETE FROM user_key_backups WHERE user_id = ?")
            .bind(&me)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        if !revoked_ids.is_empty() {
            let guilds: Vec<(String,)> = sqlx::query_as(
                "SELECT g.id FROM guilds g
                 JOIN guild_members m ON m.guild_id = g.id
                 WHERE m.user_id = ? AND g.is_encrypted = 1",
            )
            .bind(&me)
            .fetch_all(&s.db)
            .await
            .unwrap_or_default();
            for (gid,) in guilds {
                for (did,) in &revoked_ids {
                    crate::roles::broadcast_guild_event(
                        &s,
                        &gid,
                        "e2ee.device_revoked",
                        &json!({ "guild_id": gid, "user_id": me, "device_id": did }),
                    )
                    .await;
                }
            }
        }

        return Ok(Json(json!({
            "linked": true,
            "replaced": true,
            "identity_pubkey": norm_pk,
            "fingerprint": fp,
        })));
    }

    let res = sqlx::query(
        "INSERT INTO user_identities (user_id, identity_pubkey, fingerprint, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&me)
    .bind(&norm_pk)
    .bind(&fp)
    .bind(now())
    .execute(&s.db)
    .await;
    match res {
        Ok(_) => Ok(Json(
            json!({ "linked": true, "identity_pubkey": norm_pk, "fingerprint": fp }),
        )),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(ApiError::Conflict(
            "this cryptographic identity is already linked to another user",
        )),
        Err(e) => Err(e.into()),
    }
}

// ---------- Zero-Knowledge Encrypted Recovery Vault Backup ----------

#[derive(Serialize, Deserialize)]
pub struct KeyVaultBody {
    pub kdf_params: String,
    pub encrypted_vault: String,
}

pub async fn get_key_vault(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Value>> {
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT kdf_params, encrypted_vault, updated_at FROM user_key_backups WHERE user_id = ?",
    )
    .bind(&me)
    .fetch_optional(&s.db)
    .await?;
    match row {
        Some((kdf_params, encrypted_vault, updated_at)) => Ok(Json(json!({
            "exists": true,
            "kdf_params": kdf_params,
            "encrypted_vault": encrypted_vault,
            "updated_at": updated_at,
        }))),
        None => Ok(Json(json!({ "exists": false }))),
    }
}

pub async fn put_key_vault(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<KeyVaultBody>,
) -> ApiResult<Json<Value>> {
    if b.kdf_params.len() > 2048
        || b.encrypted_vault.is_empty()
        || b.encrypted_vault.len() > 256 * 1024
    {
        return Err(ApiError::BadRequest("invalid key vault payload size"));
    }
    let ts = now();
    sqlx::query(
        "INSERT INTO user_key_backups (user_id, kdf_params, encrypted_vault, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           kdf_params = excluded.kdf_params,
           encrypted_vault = excluded.encrypted_vault,
           updated_at = excluded.updated_at",
    )
    .bind(&me)
    .bind(&b.kdf_params)
    .bind(&b.encrypted_vault)
    .bind(ts)
    .execute(&s.db)
    .await?;
    Ok(Json(json!({ "saved": true, "updated_at": ts })))
}
