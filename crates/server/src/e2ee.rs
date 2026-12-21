//! Post-Quantum E2EE Delivery Service (`X-Wing = ML-KEM-768 + X25519`, `AES-256-GCM`, `Ed25519`).
//!
//! Security model: this server acts strictly as an **untrusted Delivery Service (DS)**.
//! - It NEVER receives plaintext messages, file keys, epoch secrets, or private keys.
//! - It enforces atomic monotonic epoch ordering (`UNIQUE(group_id, epoch)`), verifies commit & device
//!   signatures as defense-in-depth, and gates admission behind Zero-Trust Approval / Signed Tickets.
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tiscord_crypto::{
    CIPHERSUITE_ID, XWING_CT_LEN, XWING_PK_LEN, b64u_decode, commit_header_message,
    device_binding_message, ed25519_verify, key_package_message,
};

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    new_id, now,
    roles::{
        PERM_VIEW_CHANNEL, PERM_VOICE_CONNECT, broadcast_guild_event,
        effective_channel_permissions, has_perm,
    },
};

fn validate_len_b64(b64: &str, expected: usize, field: &'static str) -> ApiResult<()> {
    let raw = b64u_decode(b64).map_err(|_| ApiError::BadRequest(field))?;
    if raw.len() != expected {
        return Err(ApiError::BadRequest(field));
    }
    Ok(())
}

// ---------- 1. Device Key Registration & Revocation ----------

#[derive(Deserialize)]
pub struct RegisterDeviceBody {
    pub device_id: String,
    #[serde(default)]
    pub label: String,
    pub sign_pubkey: String,
    pub xwing_pubkey: String,
    #[serde(default)]
    pub identity_sig: String,
}

#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct DeviceOut {
    pub id: String,
    pub user_id: String,
    pub label: String,
    pub sign_pubkey: String,
    pub xwing_pubkey: String,
    pub identity_sig: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub revoked_at: Option<i64>,
}

pub async fn register_device(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<RegisterDeviceBody>,
) -> ApiResult<Json<DeviceOut>> {
    let device_id = b.device_id.trim();
    if device_id.is_empty()
        || device_id.len() > 80
        || !device_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(ApiError::BadRequest("invalid device_id"));
    }
    validate_len_b64(
        &b.sign_pubkey,
        32,
        "sign_pubkey must be 32-byte Ed25519 key",
    )?;
    validate_len_b64(
        &b.xwing_pubkey,
        XWING_PK_LEN,
        "xwing_pubkey must be 1216-byte X-Wing key",
    )?;

    let label: String = b.label.trim().chars().take(64).collect();
    let label = if label.is_empty() {
        "Tiscord Device".to_string()
    } else {
        label
    };

    // Every device needs a signature from its linked master identity.
    let master: Option<(String,)> =
        sqlx::query_as("SELECT identity_pubkey FROM user_identities WHERE user_id = ?")
            .bind(&me)
            .fetch_optional(&s.db)
            .await?;
    {
        let (master_pk,) = master.ok_or(ApiError::Forbidden(
            "link a master identity before registering a device",
        ))?;
        let bind_msg =
            device_binding_message(&me, device_id, b.sign_pubkey.trim(), b.xwing_pubkey.trim());
        ed25519_verify(&master_pk, bind_msg.as_bytes(), b.identity_sig.trim()).map_err(|_| {
            ApiError::Forbidden("device binding signature does not match user master identity")
        })?;
    }

    // Reject hijacking another user's device_id.
    let existing: Option<(String, Option<i64>, String, String)> = sqlx::query_as(
        "SELECT user_id, revoked_at, sign_pubkey, xwing_pubkey FROM user_devices WHERE id = ?",
    )
    .bind(device_id)
    .fetch_optional(&s.db)
    .await?;
    if let Some((owner_id, revoked_at, sign, kem)) = existing {
        if sign != b.sign_pubkey || kem != b.xwing_pubkey {
            return Err(ApiError::Conflict("device keys are immutable"));
        }
        if owner_id != me {
            return Err(ApiError::Conflict(
                "device_id already belongs to another user",
            ));
        }
        if revoked_at.is_some() {
            return Err(ApiError::Forbidden(
                "this device was revoked; generate a new device keypair",
            ));
        }
        let ts = now();
        sqlx::query(
            "UPDATE user_devices
             SET label = ?, sign_pubkey = ?, xwing_pubkey = ?, identity_sig = ?, last_seen_at = ?
             WHERE id = ? AND user_id = ?",
        )
        .bind(&label)
        .bind(b.sign_pubkey.trim())
        .bind(b.xwing_pubkey.trim())
        .bind(b.identity_sig.trim())
        .bind(ts)
        .bind(device_id)
        .bind(&me)
        .execute(&s.db)
        .await?;
    } else {
        let ts = now();
        sqlx::query(
            "INSERT INTO user_devices (id, user_id, label, sign_pubkey, xwing_pubkey, identity_sig, created_at, last_seen_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(device_id)
        .bind(&me)
        .bind(&label)
        .bind(b.sign_pubkey.trim())
        .bind(b.xwing_pubkey.trim())
        .bind(b.identity_sig.trim())
        .bind(ts)
        .bind(ts)
        .execute(&s.db)
        .await?;
    }

    let dev: DeviceOut = sqlx::query_as(
        "SELECT id, user_id, label, sign_pubkey, xwing_pubkey, identity_sig, created_at, last_seen_at, revoked_at
         FROM user_devices WHERE id = ?",
    )
    .bind(device_id)
    .fetch_one(&s.db)
    .await?;

    // Auto-admit owner's newly registered device into any encrypted guilds they own!
    let owned_enc: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM guilds WHERE owner_id = ? AND is_encrypted = 1")
            .bind(&me)
            .fetch_all(&s.db)
            .await
            .unwrap_or_default();
    let ts = now();
    for (gid,) in owned_enc {
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO e2ee_admission_requests
             (guild_id, user_id, device_id, status, decided_by, created_at, updated_at)
             VALUES (?, ?, ?, 'admitted', ?, ?, ?)",
        )
        .bind(&gid)
        .bind(&me)
        .bind(device_id)
        .bind(&me)
        .bind(ts)
        .bind(ts)
        .execute(&s.db)
        .await;
    }

    Ok(Json(dev))
}

pub async fn list_my_devices(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
) -> ApiResult<Json<Vec<DeviceOut>>> {
    let rows: Vec<DeviceOut> = sqlx::query_as(
        "SELECT id, user_id, label, sign_pubkey, xwing_pubkey, identity_sig, created_at, last_seen_at, revoked_at
         FROM user_devices WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&me)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(rows))
}

pub async fn revoke_device(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(device_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let ts = now();
    let r = sqlx::query(
        "UPDATE user_devices SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(ts)
    .bind(&device_id)
    .bind(&me)
    .execute(&s.db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }

    // Notify all encrypted guilds so online members rotate epoch keys (immediate PCS).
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
        broadcast_guild_event(
            &s,
            &gid,
            "e2ee.device_revoked",
            &json!({ "guild_id": gid, "user_id": me, "device_id": device_id }),
        )
        .await;
    }
    Ok(Json(json!({ "revoked": true, "device_id": device_id })))
}

pub async fn get_user_devices(
    State(s): State<AppState>,
    AuthUser(_me): AuthUser,
    Path(target_uid): Path<String>,
) -> ApiResult<Json<Value>> {
    let identity: Option<(String, String)> = sqlx::query_as(
        "SELECT identity_pubkey, fingerprint FROM user_identities WHERE user_id = ?",
    )
    .bind(&target_uid)
    .fetch_optional(&s.db)
    .await?;
    let devices: Vec<DeviceOut> = sqlx::query_as(
        "SELECT id, user_id, label, sign_pubkey, xwing_pubkey, identity_sig, created_at, last_seen_at, revoked_at
         FROM user_devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY last_seen_at DESC",
    )
    .bind(&target_uid)
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({
        "user_id": target_uid,
        "identity_pubkey": identity.as_ref().map(|x| &x.0),
        "fingerprint": identity.as_ref().map(|x| &x.1),
        "devices": devices,
    })))
}

// ---------- 2. One-Time Signed X-Wing KeyPackages ----------

#[derive(Deserialize)]
pub struct UploadKeyPackageItem {
    pub id: String,
    pub xwing_pubkey: String,
    pub signature: String,
}

#[derive(Deserialize)]
pub struct UploadKeyPackagesBody {
    pub device_id: String,
    pub packages: Vec<UploadKeyPackageItem>,
}

pub async fn upload_key_packages(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Json(b): Json<UploadKeyPackagesBody>,
) -> ApiResult<Json<Value>> {
    if b.packages.is_empty() || b.packages.len() > 50 {
        return Err(ApiError::BadRequest("provide 1-50 key packages"));
    }
    let dev: Option<(String,)> = sqlx::query_as(
        "SELECT sign_pubkey FROM user_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(b.device_id.trim())
    .bind(&me)
    .fetch_optional(&s.db)
    .await?;
    let (sign_pk,) = dev.ok_or(ApiError::Forbidden("active device not found"))?;

    let mut tx = s.db.begin().await?;
    let ts = now();
    let mut inserted = 0usize;
    for kp in &b.packages {
        validate_len_b64(
            &kp.xwing_pubkey,
            XWING_PK_LEN,
            "invalid xwing_pubkey in key package",
        )?;
        let msg = key_package_message(
            kp.id.trim(),
            b.device_id.trim(),
            CIPHERSUITE_ID,
            kp.xwing_pubkey.trim(),
        );
        ed25519_verify(&sign_pk, msg.as_bytes(), kp.signature.trim())
            .map_err(|_| ApiError::BadRequest("invalid key package device signature"))?;
        let r = sqlx::query(
            "INSERT OR IGNORE INTO pq_key_packages
             (id, user_id, device_id, ciphersuite, xwing_pubkey, signature, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(kp.id.trim())
        .bind(&me)
        .bind(b.device_id.trim())
        .bind(CIPHERSUITE_ID)
        .bind(kp.xwing_pubkey.trim())
        .bind(kp.signature.trim())
        .bind(ts)
        .execute(&mut *tx)
        .await?;
        inserted += r.rows_affected() as usize;
    }
    tx.commit().await?;
    Ok(Json(json!({ "uploaded": inserted })))
}

#[derive(Deserialize)]
pub struct ClaimKeyPackageBody {
    pub device_id: String,
}

pub async fn claim_key_package(
    State(s): State<AppState>,
    AuthUser(_me): AuthUser,
    Json(b): Json<ClaimKeyPackageBody>,
) -> ApiResult<Json<Value>> {
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let kp: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, ciphersuite, xwing_pubkey, signature
         FROM pq_key_packages p
         WHERE device_id = ? AND consumed_at IS NULL AND EXISTS (SELECT 1 FROM user_devices d WHERE d.id = p.device_id AND d.revoked_at IS NULL)
         ORDER BY created_at ASC LIMIT 1",
    )
    .bind(b.device_id.trim())
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((id, ciphersuite, xwing_pubkey, signature)) = kp {
        sqlx::query("UPDATE pq_key_packages SET consumed_at = ? WHERE id = ?")
            .bind(now())
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Json(json!({
            "one_time": true,
            "id": id,
            "device_id": b.device_id.trim(),
            "ciphersuite": ciphersuite,
            "xwing_pubkey": xwing_pubkey,
            "signature": signature,
        })));
    }
    tx.commit().await?;

    // Fallback to device's registered long-term signed X-Wing key.
    let dev: Option<(String, String, String)> = sqlx::query_as(
        "SELECT xwing_pubkey, sign_pubkey, identity_sig
         FROM user_devices WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(b.device_id.trim())
    .fetch_optional(&s.db)
    .await?;
    let (xwing_pubkey, sign_pubkey, identity_sig) = dev.ok_or(ApiError::NotFound)?;
    Ok(Json(json!({
        "one_time": false,
        "device_id": b.device_id.trim(),
        "ciphersuite": CIPHERSUITE_ID,
        "xwing_pubkey": xwing_pubkey,
        "sign_pubkey": sign_pubkey,
        "identity_sig": identity_sig,
    })))
}

// ---------- 3. Zero-Trust Member Admission Queue (Anti-SSH Injection) ----------

async fn is_guild_member(s: &AppState, guild_id: &str, user_id: &str) -> ApiResult<bool> {
    let r: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM guild_members WHERE guild_id = ? AND user_id = ?")
            .bind(guild_id)
            .bind(user_id)
            .fetch_optional(&s.db)
            .await?;
    Ok(r.is_some())
}

#[derive(Deserialize)]
pub struct RequestAdmissionBody {
    pub device_id: String,
}

pub async fn request_admission(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild_id): Path<String>,
    Json(b): Json<RequestAdmissionBody>,
) -> ApiResult<Json<Value>> {
    if !is_guild_member(&s, &guild_id, &me).await? {
        return Err(ApiError::Forbidden("not a member of this server"));
    }
    let guild_row: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT owner_id, is_encrypted, e2ee_admission_mode FROM guilds WHERE id = ?",
    )
    .bind(&guild_id)
    .fetch_optional(&s.db)
    .await?;
    let (owner_id, is_encrypted, admission_mode) = guild_row.ok_or(ApiError::NotFound)?;
    if is_encrypted == 0 {
        return Err(ApiError::BadRequest("server is not end-to-end encrypted"));
    }

    let dev_ok: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM user_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(b.device_id.trim())
    .bind(&me)
    .fetch_optional(&s.db)
    .await?;
    if dev_ok.is_none() {
        return Err(ApiError::BadRequest("register your device key first"));
    }

    let auto_admit = owner_id == me || admission_mode == "auto";
    let status = if auto_admit { "admitted" } else { "pending" };
    let decided_by = if auto_admit {
        Some(owner_id.clone())
    } else {
        None
    };
    let ts = now();
    let created = sqlx::query(
        "INSERT INTO e2ee_admission_requests
         (guild_id, user_id, device_id, ticket_id, ticket_proof, status, decided_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(guild_id, device_id) DO NOTHING",
    )
    .bind(&guild_id)
    .bind(&me)
    .bind(b.device_id.trim())
    .bind(new_id())
    .bind(Option::<String>::None)
    .bind(status)
    .bind(&decided_by)
    .bind(ts)
    .bind(ts)
    .execute(&s.db)
    .await?;

    let (mut actual_status,): (String,) = sqlx::query_as(
        "SELECT status FROM e2ee_admission_requests WHERE guild_id = ? AND device_id = ?",
    )
    .bind(&guild_id)
    .bind(b.device_id.trim())
    .fetch_one(&s.db)
    .await?;

    if actual_status == "pending" && auto_admit {
        sqlx::query(
            "UPDATE e2ee_admission_requests SET status = 'admitted', decided_by = ?, updated_at = ?
             WHERE guild_id = ? AND device_id = ? AND status = 'pending'",
        )
        .bind(&owner_id)
        .bind(ts)
        .bind(&guild_id)
        .bind(b.device_id.trim())
        .execute(&s.db)
        .await?;
        actual_status = "admitted".to_string();
        crate::roles::broadcast_roster_viewers(
            &s,
            &guild_id,
            Some(&me),
            "e2ee.admission_updated",
            &json!({
                "guild_id": guild_id,
                "device_id": b.device_id.trim(),
                "status": "admitted",
            }),
        )
        .await;
    }

    if created.rows_affected() != 0 && actual_status == "pending" {
        crate::roles::broadcast_roster_viewers(
            &s,
            &guild_id,
            Some(&me),
            "e2ee.admission_requested",
            &json!({
                "guild_id": guild_id,
                "user_id": me,
                "device_id": b.device_id.trim(),
                "has_ticket_proof": false,
            }),
        )
        .await;
    }

    Ok(Json(json!({ "status": actual_status })))
}

#[derive(sqlx::FromRow, Serialize)]
pub struct GuildDeviceDirectoryRow {
    #[serde(skip)]
    hidden: bool,
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub identity_pubkey: Option<String>,
    pub fingerprint: Option<String>,
    pub device_id: String,
    pub device_label: String,
    pub sign_pubkey: String,
    pub xwing_pubkey: String,
    pub identity_sig: String,
    pub admission_status: Option<String>,
    pub ticket_id: Option<String>,
    pub ticket_proof: Option<String>,
}

#[derive(Deserialize)]
pub struct DirectoryQuery {
    group_id: Option<String>,
}

pub async fn guild_e2ee_devices(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(guild_id): Path<String>,
    Query(q): Query<DirectoryQuery>,
) -> ApiResult<Json<Vec<GuildDeviceDirectoryRow>>> {
    // Encrypted channels need the authorized recipients' keys for epoch changes.
    // The unscoped device directory must follow the guild roster policy.
    let full = crate::api::can_list_members(&s, &guild_id, &me).await?;
    let manager = crate::api::roster_manager(&s, &guild_id, &me).await?;
    let only_user = (!full && q.group_id.is_none()).then_some(me.as_str());
    let rows: Vec<GuildDeviceDirectoryRow> = sqlx::query_as(
        "SELECT m.hidden, m.user_id, u.username, m.role,
                ui.identity_pubkey, ui.fingerprint,
                d.id AS device_id, d.label AS device_label,
                d.sign_pubkey, d.xwing_pubkey, d.identity_sig,
                ar.status AS admission_status, ar.ticket_id, ar.ticket_proof
         FROM guild_members m
         JOIN users u ON u.id = m.user_id
         JOIN user_devices d ON d.user_id = m.user_id AND d.revoked_at IS NULL
         JOIN user_identities ui ON ui.user_id = m.user_id
         LEFT JOIN e2ee_admission_requests ar ON ar.guild_id = m.guild_id AND ar.device_id = d.id
         WHERE m.guild_id = ? AND (?2 IS NULL OR m.user_id = ?2)
         ORDER BY m.joined_at ASC, d.created_at ASC",
    )
    .bind(&guild_id)
    .bind(only_user)
    .fetch_all(&s.db)
    .await?;
    if let Some(group) = q.group_id {
        let scope = if group.starts_with("voice:") {
            "voice"
        } else {
            "text"
        };
        let (_, allowed) = authorize_group_access(&s, &me, &group, scope, Some(&guild_id)).await?;
        let recipients = rows
            .into_iter()
            .filter(|row| allowed.contains(&row.user_id));
        return Ok(Json(
            recipients
                .filter_map(|mut row| {
                    if (!full || (row.hidden && !manager)) && row.user_id != me {
                        if row.admission_status.as_deref() != Some("admitted") {
                            return None;
                        }
                        row.username.clear();
                        row.role.clear();
                        row.device_label.clear();
                    }
                    Some(row)
                })
                .collect(),
        ));
    }
    Ok(Json(
        rows.into_iter()
            .filter(|row| manager || !row.hidden || row.user_id == me)
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct DecideAdmissionBody {
    pub proof: Option<String>,
    pub approve: bool,
}

pub async fn decide_admission(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path((guild_id, device_id)): Path<(String, String)>,
    Json(b): Json<DecideAdmissionBody>,
) -> ApiResult<Json<Value>> {
    let g: Option<(String, String)> = sqlx::query_as(
        "SELECT owner_id, e2ee_admission_mode FROM guilds WHERE id = ? AND is_encrypted = 1",
    )
    .bind(&guild_id)
    .fetch_optional(&s.db)
    .await?;
    let (owner_id, mode) = g.ok_or(ApiError::NotFound)?;

    // A ticket authorizes exactly one pending device. The owner can approve
    // directly or give its signature to that device out of band.
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let request: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT a.user_id, a.ticket_id, i.identity_pubkey, d.identity_sig
         FROM e2ee_admission_requests a JOIN user_devices d ON d.id = a.device_id AND d.user_id = a.user_id
         JOIN user_identities i ON i.user_id = d.user_id
         JOIN guild_members m ON m.guild_id = a.guild_id AND m.user_id = a.user_id
         WHERE a.guild_id = ? AND a.device_id = ? AND a.status = 'pending' AND d.revoked_at IS NULL")
        .bind(&guild_id).bind(&device_id).fetch_optional(&mut *tx).await?;
    let (uid, nonce, master, binding) = request.ok_or(ApiError::NotFound)?;
    if me != owner_id && !(b.approve && mode == "signed_ticket" && me == uid) {
        return Err(ApiError::Forbidden("only the owner can issue an admission"));
    }
    if b.approve {
        let owner_key: String =
            sqlx::query_scalar("SELECT identity_pubkey FROM user_identities WHERE user_id = ?")
                .bind(&owner_id)
                .fetch_one(&mut *tx)
                .await?;
        let msg = format!(
            "tiscord-admit-v1\n{guild_id}\n{nonce}\n{uid}\n{device_id}\n{master}\n{binding}"
        );
        ed25519_verify(
            &owner_key,
            msg.as_bytes(),
            b.proof.as_deref().unwrap_or_default(),
        )
        .map_err(|_| ApiError::Forbidden("invalid signed admission"))?;
    }
    let next_status = if b.approve { "admitted" } else { "rejected" };
    let r = sqlx::query(
        "UPDATE e2ee_admission_requests
         SET status = ?, decided_by = ?, updated_at = ?, ticket_proof = ?
         WHERE guild_id = ? AND device_id = ?",
    )
    .bind(next_status)
    .bind(&owner_id)
    .bind(now())
    .bind(&b.proof)
    .bind(&guild_id)
    .bind(&device_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }

    let req_user: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM e2ee_admission_requests WHERE guild_id = ? AND device_id = ?",
    )
    .bind(&guild_id)
    .bind(&device_id)
    .fetch_optional(&s.db)
    .await?;
    crate::roles::broadcast_roster_viewers(
        &s,
        &guild_id,
        req_user.as_deref(),
        "e2ee.admission_updated",
        &json!({
            "guild_id": guild_id,
            "device_id": device_id,
            "status": next_status,
            "decided_by": me,
        }),
    )
    .await;
    Ok(Json(
        json!({ "status": next_status, "device_id": device_id }),
    ))
}

// ---------- 4. Atomic Epoch Commits & Per-Device X-Wing Wraps ----------

#[derive(Deserialize, Serialize, Clone)]
pub struct EpochWrapInput {
    pub package_id: Option<String>,
    pub target_device_id: String,
    pub xwing_ct: String,
    pub wrapped_secret: String,
}

#[derive(Deserialize)]
pub struct CommitEpochBody {
    pub guild_id: Option<String>,
    pub scope: String,
    pub epoch: i64,
    #[serde(default)]
    pub prev_epoch_hash: String,
    pub roster_json: String,
    pub roster_hash: String,
    pub wraps_hash: String,
    pub committer_device_id: String,
    pub signature: String,
    pub wraps: Vec<EpochWrapInput>,
}

async fn authorize_group_access(
    s: &AppState,
    me: &str,
    group_id: &str,
    scope: &str,
    guild_id: Option<&str>,
) -> ApiResult<(Option<String>, Vec<String>)> {
    match scope {
        "text" | "voice" => {
            if (scope == "voice") != group_id.starts_with("voice:") {
                return Err(ApiError::BadRequest("invalid channel scope"));
            }
            let chan_id = group_id.strip_prefix("voice:").unwrap_or(group_id);
            let (gid, kind): (String, String) = sqlx::query_as(
                "SELECT c.guild_id, c.kind FROM channels c JOIN guilds g ON g.id = c.guild_id
                 WHERE c.id = ? AND g.is_encrypted = 1",
            )
            .bind(chan_id)
            .fetch_optional(&s.db)
            .await?
            .ok_or(ApiError::NotFound)?;
            if guild_id.is_some_and(|g| g != gid) || (scope == "voice" && kind != "voice") {
                return Err(ApiError::BadRequest(
                    "channel does not match encryption group",
                ));
            }
            let members: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT a.user_id FROM e2ee_admission_requests a JOIN user_devices d ON d.id = a.device_id
                 WHERE a.guild_id = ? AND a.status = 'admitted' AND d.revoked_at IS NULL")
                .bind(&gid).fetch_all(&s.db).await?;
            let mut allowed = Vec::new();
            for uid in members {
                if let Some(perms) = effective_channel_permissions(s, &gid, chan_id, &uid).await?
                    && has_perm(perms, PERM_VIEW_CHANNEL)
                    && (scope != "voice" || has_perm(perms, PERM_VOICE_CONNECT))
                {
                    allowed.push(uid);
                }
            }
            if !allowed.iter().any(|u| u == me) {
                return Err(ApiError::Forbidden("admission and channel access required"));
            }
            Ok((Some(gid), allowed))
        }
        "dm" => {
            if guild_id.is_some() {
                return Err(ApiError::BadRequest("DM groups have no guild"));
            }
            if let Some(saved_uid) = group_id.strip_prefix("saved:") {
                if saved_uid != me {
                    return Err(ApiError::Forbidden(
                        "cannot access another user's Saved Messages E2EE key",
                    ));
                }
                return Ok((None, vec![me.to_string()]));
            }
            if let Some(gdm_id) = group_id.strip_prefix("gdm:") {
                if !crate::groups::is_group_member(s, gdm_id, me).await? {
                    return Err(ApiError::Forbidden("not a member of this group DM"));
                }
                if !sqlx::query_scalar::<_, bool>("SELECT is_encrypted FROM dm_groups WHERE id = ?")
                    .bind(gdm_id)
                    .fetch_one(&s.db)
                    .await?
                {
                    return Err(ApiError::BadRequest("group DM is not encrypted"));
                }
                let members = crate::groups::group_member_ids(s, gdm_id).await?;
                return Ok((None, members));
            }
            // Format: "dm:<uid_a>:<uid_b>"
            let parts: Vec<&str> = group_id.split(':').collect();
            if parts.len() != 3
                || parts[0] != "dm"
                || parts[1] >= parts[2]
                || (parts[1] != me && parts[2] != me)
            {
                return Err(ApiError::Forbidden(
                    "not a participant of this DM encryption group",
                ));
            }
            let peer = if parts[1] == me { parts[2] } else { parts[1] };
            crate::dm::require_dm_access(s, me, peer).await?;
            if parts[1] == parts[2] {
                Ok((None, vec![me.to_string()]))
            } else {
                Ok((None, vec![parts[1].to_string(), parts[2].to_string()]))
            }
        }
        _ => Err(ApiError::BadRequest(
            "scope must be 'text', 'voice', or 'dm'",
        )),
    }
}

pub(crate) fn digest(value: &str) -> String {
    crate::auth::sha256_hex(value)
}

async fn revision(s: &AppState) -> ApiResult<i64> {
    Ok(sqlx::query_scalar("SELECT revision FROM e2ee_policy")
        .fetch_one(&s.db)
        .await?)
}

async fn recipients(s: &AppState, guild: Option<&str>, users: &[String]) -> ApiResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT d.id FROM user_devices d JOIN user_identities i ON i.user_id = d.user_id
         WHERE d.revoked_at IS NULL AND d.user_id IN (SELECT value FROM json_each(?1))
           AND (?2 IS NULL OR EXISTS (SELECT 1 FROM e2ee_admission_requests a WHERE a.guild_id = ?2
                AND a.user_id = d.user_id AND a.device_id = d.id AND a.status = 'admitted'))
         ORDER BY d.id",
    )
    .bind(json!(users).to_string())
    .bind(guild)
    .fetch_all(&s.db)
    .await?)
}

async fn checked_write(
    s: &AppState,
    expected: i64,
) -> ApiResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let actual: i64 = sqlx::query_scalar("SELECT revision FROM e2ee_policy")
        .fetch_one(&mut *tx)
        .await?;
    if actual != expected {
        return Err(ApiError::Conflict(
            "authorization changed; synchronize keys",
        ));
    }
    Ok(tx)
}

pub fn dm_group(me: &str, peer: &str) -> String {
    match me.cmp(peer) {
        std::cmp::Ordering::Equal => format!("saved:{me}"),
        std::cmp::Ordering::Less => format!("dm:{me}:{peer}"),
        std::cmp::Ordering::Greater => format!("dm:{peer}:{me}"),
    }
}

// Hold the writer lock through the message insert/edit. When permissions change,
// recompute the recipient set before accepting another message at this epoch.
pub async fn message_write(
    s: &AppState,
    me: &str,
    group: &str,
    encrypted: bool,
    epoch: Option<i64>,
    device: Option<&str>,
    content: &str,
) -> ApiResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
    if !encrypted {
        return Ok(s.db.begin().await?);
    }
    let epoch = epoch.ok_or(ApiError::BadRequest("missing epoch"))?;
    let device = device.ok_or(ApiError::BadRequest("missing sender device"))?;
    let env: Value = serde_json::from_str(content)
        .map_err(|_| ApiError::BadRequest("invalid encrypted envelope"))?;
    if env["v"] != 1 || env["e"] != epoch || env["d"] != device || env["s"] != "XWING" {
        return Err(ApiError::BadRequest("encrypted envelope metadata mismatch"));
    }
    let rev = revision(s).await?;
    let (scope, guild, checked): (String, Option<String>, i64) = sqlx::query_as(
        "SELECT scope, guild_id, checked_revision FROM e2ee_groups WHERE group_id = ? AND epoch = ?")
        .bind(group).bind(epoch).fetch_optional(&s.db).await?.ok_or(ApiError::Conflict("stale epoch"))?;
    let expected = if rev != checked {
        let (_, allowed) = authorize_group_access(s, me, group, &scope, guild.as_deref()).await?;
        Some(recipients(s, guild.as_deref(), &allowed).await?)
    } else {
        None
    };
    let mut tx = checked_write(s, rev).await?;
    let sign: String = sqlx::query_scalar(
        "SELECT d.sign_pubkey FROM user_devices d JOIN e2ee_wraps w ON w.target_device_id = d.id
         JOIN e2ee_groups g ON g.group_id = w.group_id AND g.epoch = w.epoch
         WHERE d.id = ? AND d.user_id = ? AND d.revoked_at IS NULL AND g.group_id = ? AND g.epoch = ?")
        .bind(device).bind(me).bind(group).bind(epoch).fetch_optional(&mut *tx).await?
        .ok_or(ApiError::Forbidden("device has no active key for this epoch"))?;
    let signature = env["sig"]
        .as_str()
        .ok_or(ApiError::BadRequest("unsigned message"))?;
    let signed = json!([
        "tiscord-message-v1",
        group,
        me,
        epoch,
        device,
        env["c"],
        env["salt"],
        env["n"],
        env["ct"]
    ])
    .to_string();
    ed25519_verify(&sign, signed.as_bytes(), signature)
        .map_err(|_| ApiError::Forbidden("invalid sender signature"))?;
    if let Some(expected) = expected {
        let actual: Vec<String> = sqlx::query_scalar(
            "SELECT target_device_id FROM e2ee_wraps WHERE group_id = ? AND epoch = ? ORDER BY target_device_id")
            .bind(group).bind(epoch).fetch_all(&mut *tx).await?;
        if expected != actual {
            return Err(ApiError::Conflict(
                "recipient list changed; rotate the epoch",
            ));
        }
        sqlx::query("UPDATE e2ee_groups SET checked_revision = ? WHERE group_id = ?")
            .bind(rev)
            .bind(group)
            .execute(&mut *tx)
            .await?;
    }
    Ok(tx)
}

pub async fn commit_epoch(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
    Json(b): Json<CommitEpochBody>,
) -> ApiResult<Json<Value>> {
    if b.epoch < 1 || b.wraps.is_empty() || b.wraps.len() > 1000 {
        return Err(ApiError::BadRequest("invalid epoch or wraps count"));
    }
    let rev = revision(&s).await?;
    let (resolved_guild_id, notify_users) =
        authorize_group_access(&s, &me, &group_id, &b.scope, b.guild_id.as_deref()).await?;

    // Verify committer owns this active device and signed the canonical commit header!
    let dev: Option<(String,)> = sqlx::query_as(
        "SELECT sign_pubkey FROM user_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(b.committer_device_id.trim())
    .bind(&me)
    .fetch_optional(&s.db)
    .await?;
    let (sign_pk,) = dev.ok_or(ApiError::Forbidden("invalid or revoked committer device"))?;

    let header_msg = commit_header_message(
        &group_id,
        b.epoch as u64,
        &b.prev_epoch_hash,
        &b.roster_hash,
        &b.wraps_hash,
        &me,
        b.committer_device_id.trim(),
    );
    ed25519_verify(&sign_pk, header_msg.as_bytes(), b.signature.trim())
        .map_err(|_| ApiError::Forbidden("invalid commit Ed25519 signature"))?;

    for w in &b.wraps {
        validate_len_b64(&w.xwing_ct, XWING_CT_LEN, "xwing_ct must be 1120 bytes")?;
        if w.wrapped_secret.is_empty() || w.wrapped_secret.len() > 512 {
            return Err(ApiError::BadRequest("invalid wrapped_secret"));
        }
    }

    let expected = recipients(&s, resolved_guild_id.as_deref(), &notify_users).await?;
    let mut wraps = b.wraps.clone();
    wraps.sort_by(|a, b| a.target_device_id.cmp(&b.target_device_id));
    let proofs = wraps
        .iter()
        .map(|w| {
            format!(
                "{}:{}:{}",
                w.target_device_id,
                w.package_id.as_deref().unwrap_or_default(),
                digest(&format!("{}:{}", w.xwing_ct, w.wrapped_secret))
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let roster: Vec<Value> =
        serde_json::from_str(&b.roster_json).map_err(|_| ApiError::BadRequest("invalid roster"))?;
    if b.roster_hash != digest(&b.roster_json) || b.wraps_hash != digest(&proofs) {
        return Err(ApiError::BadRequest("roster or wrap digest mismatch"));
    }
    if !expected.contains(&b.committer_device_id)
        || expected
            .iter()
            .ne(wraps.iter().map(|w| &w.target_device_id))
        || expected
            .iter()
            .map(String::as_str)
            .ne(roster.iter().filter_map(|r| r["device_id"].as_str()))
        || roster.len() != expected.len()
    {
        return Err(ApiError::Forbidden(
            "epoch must cover exactly the authorized devices",
        ));
    }
    let mut tx = checked_write(&s, rev).await?;
    for (r, w) in roster.iter().zip(wraps.iter()) {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_devices d JOIN user_identities i ON i.user_id = d.user_id
             WHERE d.id = ? AND d.user_id = ? AND d.sign_pubkey = ? AND i.identity_pubkey = ?
             AND d.xwing_pubkey = ? AND d.identity_sig = ?)")
            .bind(&w.target_device_id).bind(r["user_id"].as_str()).bind(r["sign_pubkey"].as_str())
            .bind(r["identity_pubkey"].as_str()).bind(r["xwing_pubkey"].as_str()).bind(r["identity_sig"].as_str())
            .fetch_one(&mut *tx).await?;
        if !active {
            return Err(ApiError::Forbidden("unverified roster device"));
        }
        if let Some(kp) = &w.package_id {
            let claimed: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pq_key_packages
                WHERE id = ? AND device_id = ? AND consumed_at IS NOT NULL)",
            )
            .bind(kp)
            .bind(&w.target_device_id)
            .fetch_one(&mut *tx)
            .await?;
            if !claimed {
                return Err(ApiError::BadRequest("invalid key package"));
            }
        }
    }
    let current: Option<(i64,)> =
        sqlx::query_as("SELECT epoch FROM e2ee_groups WHERE group_id = ?")
            .bind(&group_id)
            .fetch_optional(&mut *tx)
            .await?;
    let expected_epoch = current.map(|(e,)| e + 1).unwrap_or(1);
    if b.epoch != expected_epoch {
        return Err(ApiError::Conflict(
            "epoch mismatch; fetch latest commit and retry",
        ));
    }

    let previous: Option<String> =
        sqlx::query_scalar("SELECT signature FROM e2ee_commits WHERE group_id = ? AND epoch = ?")
            .bind(&group_id)
            .bind(b.epoch - 1)
            .fetch_optional(&mut *tx)
            .await?;
    if b.prev_epoch_hash != previous.as_deref().map(digest).unwrap_or_default() {
        return Err(ApiError::Conflict("invalid previous commit hash"));
    }
    let ts = now();
    if current.is_none() {
        sqlx::query(
            "INSERT INTO e2ee_groups (group_id, guild_id, scope, ciphersuite, epoch, roster_hash, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&group_id)
        .bind(&resolved_guild_id)
        .bind(&b.scope)
        .bind(CIPHERSUITE_ID)
        .bind(b.epoch)
        .bind(&b.roster_hash)
        .bind(ts)
        .bind(ts)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE e2ee_groups SET epoch = ?, roster_hash = ?, updated_at = ? WHERE group_id = ?",
        )
        .bind(b.epoch)
        .bind(&b.roster_hash)
        .bind(ts)
        .bind(&group_id)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query("UPDATE e2ee_groups SET checked_revision = ? WHERE group_id = ?")
        .bind(rev)
        .bind(&group_id)
        .execute(&mut *tx)
        .await?;
    let commit_id = new_id();
    sqlx::query(
        "INSERT INTO e2ee_commits
         (id, group_id, epoch, committer_user_id, committer_device_id, prev_epoch_hash, roster_json, roster_hash, wraps_hash, signature, created_at, wrap_proofs)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&commit_id)
    .bind(&group_id)
    .bind(b.epoch)
    .bind(&me)
    .bind(b.committer_device_id.trim())
    .bind(&b.prev_epoch_hash)
    .bind(&b.roster_json)
    .bind(&b.roster_hash)
    .bind(&b.wraps_hash)
    .bind(b.signature.trim())
    .bind(ts).bind(&proofs)
    .execute(&mut *tx)
    .await?;

    for w in &b.wraps {
        sqlx::query(
            "INSERT INTO e2ee_wraps (commit_id, group_id, epoch, target_device_id, xwing_ct, wrapped_secret, package_id)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&commit_id)
        .bind(&group_id)
        .bind(b.epoch)
        .bind(w.target_device_id.trim())
        .bind(w.xwing_ct.trim())
        .bind(w.wrapped_secret.trim()).bind(&w.package_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let ev = json!({
        "commit_id": commit_id,
        "group_id": group_id,
        "guild_id": resolved_guild_id,
        "scope": b.scope,
        "epoch": b.epoch,
        "roster_hash": b.roster_hash,
        "committer_user_id": me,
        "committer_device_id": b.committer_device_id.trim(),
    });
    for uid in notify_users {
        s.hub.send(&uid, "e2ee.commit", &ev).await;
    }

    Ok(Json(
        json!({ "commit_id": commit_id, "group_id": group_id, "epoch": b.epoch }),
    ))
}

#[derive(Deserialize)]
pub struct GroupStateQuery {
    pub device_id: String,
    #[serde(default)]
    pub since_epoch: i64,
}

#[derive(sqlx::FromRow, Serialize)]
struct CommitWithWrapRow {
    id: String,
    epoch: i64,
    committer_user_id: String,
    committer_device_id: String,
    prev_epoch_hash: String,
    roster_json: String,
    roster_hash: String,
    wraps_hash: String,
    signature: String,
    created_at: i64,
    wrap_proofs: String,
    package_id: Option<String>,
    xwing_ct: Option<String>,
    wrapped_secret: Option<String>,
}

pub async fn get_group_state(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    Path(group_id): Path<String>,
    Query(q): Query<GroupStateQuery>,
) -> ApiResult<Json<Value>> {
    // Verify caller owns the queried device_id.
    let owns_dev: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM user_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(q.device_id.trim())
    .bind(&me)
    .fetch_optional(&s.db)
    .await?;
    if owns_dev.is_none() {
        return Err(ApiError::Forbidden(
            "device does not belong to current user",
        ));
    }

    let grp: Option<(Option<String>, String, String, i64, String)> = sqlx::query_as(
        "SELECT guild_id, scope, ciphersuite, epoch, roster_hash FROM e2ee_groups WHERE group_id = ? AND epoch > 0",
    )
    .bind(&group_id)
    .fetch_optional(&s.db)
    .await?;

    let Some((guild_id, scope, ciphersuite, epoch, roster_hash)) = grp else {
        return Ok(Json(json!({
            "exists": false,
            "group_id": group_id,
            "epoch": 0,
            "commits": [],
        })));
    };

    let (_, allowed) =
        authorize_group_access(&s, &me, &group_id, &scope, guild_id.as_deref()).await?;

    let devices = recipients(&s, guild_id.as_deref(), &allowed).await?;
    if !devices.contains(&q.device_id) {
        return Err(ApiError::Forbidden("device is not admitted"));
    }
    let commits: Vec<CommitWithWrapRow> = sqlx::query_as(
        "SELECT c.id, c.epoch, c.committer_user_id, c.committer_device_id, c.prev_epoch_hash,
                c.roster_json, c.roster_hash, c.wraps_hash, c.signature, c.created_at,
                c.wrap_proofs, w.package_id, w.xwing_ct, w.wrapped_secret
         FROM e2ee_commits c
         LEFT JOIN e2ee_wraps w ON w.commit_id = c.id AND w.target_device_id = ?
         WHERE c.group_id = ? AND c.epoch > ?
         ORDER BY c.epoch ASC",
    )
    .bind(q.device_id.trim())
    .bind(&group_id)
    .bind(q.since_epoch)
    .fetch_all(&s.db)
    .await?;

    Ok(Json(json!({
        "exists": true,
        "devices": devices,
        "group_id": group_id,
        "guild_id": guild_id,
        "scope": scope,
        "ciphersuite": ciphersuite,
        "epoch": epoch,
        "roster_hash": roster_hash,
        "commits": commits,
    })))
}
