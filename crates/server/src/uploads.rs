//! Autumn-inspired file & media pipeline (AGPL-3.0):
//! - Magic-byte MIME verification (`infer`) + active-content downgrade (`nosniff`)
//! - Anti-decompression-bomb guard (`imagesize`, max 40 MP / 10,000 px per side)
//! - EXIF orientation normalization & full EXIF/GPS metadata stripping
//! - 28-byte `ThumbHash` placeholder generation & lightweight WebP previews
//! - Content-addressable `SHA-256` deduplication (`file_hashes`) for unencrypted uploads
//! - Zero-RAM-spike 64 KiB streaming downloads with RFC 9110 `Range` (`206` / `416`)
//! - Multi-attachment linking (up to 10 attachments per message) & orphan upload reaper

use std::{
    collections::{HashMap, HashSet},
    io::{Cursor, SeekFrom},
    path::PathBuf,
    time::Duration,
};

use axum::{
    Json,
    body::Body,
    extract::{Multipart, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64_STD};
use image::{
    DynamicImage, ImageFormat, ImageReader, Limits, codecs::jpeg::JpegEncoder, imageops::FilterType,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    auth::AuthUser,
    error::{ApiError, ApiResult},
    new_id, now,
};

pub const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024; // Hard cap 50 MiB
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 10;
pub const MAX_IMAGE_SIDE: usize = 10_000;
pub const MAX_IMAGE_PIXELS: u64 = 40_000_000; // 40 megapixels (Autumn anti-bomb cap)
const PREVIEW_MAX_SIDE: u32 = 1280;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const ORPHAN_TTL_SECS: i64 = 3600; // 1 hour

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AttachmentOut {
    pub id: String,
    pub filename: String,
    pub mime: String,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbhash_b64: Option<String>,
    pub spoiler: bool,
    pub has_preview: bool,
}

#[derive(sqlx::FromRow)]
struct AttachmentDbRow {
    id: String,
    filename: String,
    mime: String,
    size: i64,
    width: Option<i64>,
    height: Option<i64>,
    thumbhash_b64: Option<String>,
    spoiler: i64,
    has_preview: i64,
}

impl From<AttachmentDbRow> for AttachmentOut {
    fn from(r: AttachmentDbRow) -> Self {
        Self {
            id: r.id,
            filename: r.filename,
            mime: r.mime,
            size: r.size,
            width: r.width,
            height: r.height,
            thumbhash_b64: r.thumbhash_b64,
            spoiler: r.spoiler != 0,
            has_preview: r.has_preview != 0,
        }
    }
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("file").trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != ';')
        .take(120)
        .collect();
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

fn has_active_web_prefix(bytes: &[u8]) -> bool {
    let head_len = bytes.len().min(512);
    let head = String::from_utf8_lossy(&bytes[..head_len])
        .trim_start()
        .to_ascii_lowercase();
    head.starts_with("<svg")
        || head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<script")
        || head.starts_with("<?xml") && head.contains("<svg")
}

fn has_dangerous_extension(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    [
        ".svg", ".svgz", ".html", ".htm", ".xhtml", ".js", ".mjs", ".cjs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Inspect file magic bytes first (`infer`) and downgrade any active/scriptable content
/// (HTML, SVG, XML, JS, executables) to `application/octet-stream`.
pub fn detect_safe_mime(bytes: &[u8], client_mime: Option<&str>, filename: &str) -> String {
    if has_active_web_prefix(bytes) || has_dangerous_extension(filename) {
        return "application/octet-stream".to_string();
    }
    if let Some(kind) = infer::get(bytes) {
        let detected = match kind.mime_type() {
            "audio/x-wav" => "audio/wav",
            other => other,
        };
        return match detected {
            "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "application/pdf"
            | "audio/mpeg" | "audio/ogg" | "audio/wav" | "video/mp4" | "video/webm"
            | "application/zip" => detected.to_string(),
            _ => "application/octet-stream".to_string(),
        };
    }

    let claimed = client_mime
        .unwrap_or("application/octet-stream")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if claimed == "text/plain" && std::str::from_utf8(bytes).is_ok() {
        return "text/plain".to_string();
    }
    "application/octet-stream".to_string()
}

fn is_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    )
}

fn legacy_file_path(s: &AppState, id: &str) -> PathBuf {
    PathBuf::from(&s.config.upload_dir).join(id)
}

fn cas_rel_path(sha256: &str) -> String {
    format!("cas/{sha256}")
}

fn cas_preview_rel_path(sha256: &str) -> String {
    format!("cas/{sha256}.preview.webp")
}

fn resolve_upload_rel(s: &AppState, rel: &str) -> PathBuf {
    PathBuf::from(&s.config.upload_dir).join(rel)
}

struct ProcessedMedia {
    bytes: Vec<u8>,
    preview_webp: Option<Vec<u8>>,
    mime: String,
    width: Option<i64>,
    height: Option<i64>,
    thumbhash_b64: Option<String>,
    animated: bool,
}

fn read_exif_info(bytes: &[u8]) -> (bool, u32) {
    let mut cursor = Cursor::new(bytes);
    let Ok(exif) = exif::Reader::new().read_from_container(&mut cursor) else {
        return (false, 1);
    };
    let orientation = exif
        .get_field(exif::Tag::Orientation, exif::In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .unwrap_or(1);
    (true, orientation)
}

fn apply_exif_orientation(img: DynamicImage, orientation: u32) -> DynamicImage {
    match orientation {
        2 => img.fliph(),
        3 => img.rotate180(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        6 => img.rotate90(),
        7 => img.rotate270().fliph(),
        8 => img.rotate270(),
        _ => img,
    }
}

fn compute_thumbhash_b64(img: &DynamicImage) -> Option<String> {
    let thumb = img.thumbnail(100, 100);
    let (tw, th) = (thumb.width() as usize, thumb.height() as usize);
    if tw == 0 || th == 0 || tw > 100 || th > 100 {
        return None;
    }
    let rgba = thumb.to_rgba8();
    let hash = thumbhash::rgba_to_thumb_hash(tw, th, rgba.as_raw());
    Some(B64_STD.encode(hash))
}

fn encode_webp_preview(img: &DynamicImage) -> Option<Vec<u8>> {
    let (w, h) = (img.width(), img.height());
    let resized = if w > PREVIEW_MAX_SIDE || h > PREVIEW_MAX_SIDE {
        img.resize(PREVIEW_MAX_SIDE, PREVIEW_MAX_SIDE, FilterType::Triangle)
    } else {
        return None;
    };
    let mut out = Vec::new();
    resized
        .write_to(&mut Cursor::new(&mut out), ImageFormat::WebP)
        .ok()?;
    Some(out)
}

/// Runs inside `spawn_blocking`: enforces anti-bomb pixel limits, applies EXIF orientation,
/// strips EXIF/GPS tags via clean re-encoding, and produces a 28-byte ThumbHash + WebP preview.
fn process_unencrypted_media_sync(bytes: Vec<u8>, mime: String) -> ApiResult<ProcessedMedia> {
    if !is_image_mime(&mime) {
        return Ok(ProcessedMedia {
            bytes,
            preview_webp: None,
            mime,
            width: None,
            height: None,
            thumbhash_b64: None,
            animated: false,
        });
    }

    let dim = imagesize::blob_size(&bytes)
        .map_err(|_| ApiError::BadRequest("corrupt or unreadable image header"))?;
    if dim.width == 0
        || dim.height == 0
        || dim.width > MAX_IMAGE_SIDE
        || dim.height > MAX_IMAGE_SIDE
        || (dim.width as u64).saturating_mul(dim.height as u64) > MAX_IMAGE_PIXELS
    {
        return Err(ApiError::BadRequest(
            "image dimensions exceed maximum safe limit (40 MP / 10000px)",
        ));
    }

    let fmt = match mime.as_str() {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/gif" => ImageFormat::Gif,
        "image/webp" => ImageFormat::WebP,
        _ => unreachable!(),
    };

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_SIDE as u32);
    limits.max_image_height = Some(MAX_IMAGE_SIDE as u32);
    limits.max_alloc = Some(256 * 1024 * 1024);

    let mut reader = ImageReader::with_format(Cursor::new(&bytes), fmt);
    reader.limits(limits);
    let decoded = reader
        .decode()
        .map_err(|_| ApiError::BadRequest("failed to decode image"))?;

    if fmt == ImageFormat::Gif {
        let thumbhash_b64 = compute_thumbhash_b64(&decoded);
        let preview_webp = encode_webp_preview(&decoded);
        return Ok(ProcessedMedia {
            bytes,
            preview_webp,
            mime,
            width: Some(dim.width as i64),
            height: Some(dim.height as i64),
            thumbhash_b64,
            animated: true,
        });
    }

    let (_, orientation) = read_exif_info(&bytes);
    let oriented = apply_exif_orientation(decoded, orientation);
    let width = oriented.width() as i64;
    let height = oriented.height() as i64;
    let thumbhash_b64 = compute_thumbhash_b64(&oriented);
    let preview_webp = encode_webp_preview(&oriented);

    // Strip all EXIF/GPS/XMP/tEXt metadata by re-encoding clean pixel data.
    let clean_bytes = match fmt {
        ImageFormat::Jpeg => {
            let mut out = Vec::with_capacity(bytes.len());
            let rgb = oriented.to_rgb8();
            let mut enc = JpegEncoder::new_with_quality(&mut out, 90);
            enc.encode_image(&rgb)
                .map_err(|_| ApiError::Internal("failed to encode sanitized JPEG".into()))?;
            out
        }
        ImageFormat::Png => {
            let mut out = Vec::with_capacity(bytes.len());
            oriented
                .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
                .map_err(|_| ApiError::Internal("failed to encode sanitized PNG".into()))?;
            out
        }
        ImageFormat::WebP => {
            let mut out = Vec::new();
            oriented
                .write_to(&mut Cursor::new(&mut out), ImageFormat::WebP)
                .map_err(|_| ApiError::Internal("failed to encode sanitized WebP".into()))?;
            out
        }
        _ => bytes,
    };

    Ok(ProcessedMedia {
        bytes: clean_bytes,
        preview_webp,
        mime,
        width: Some(width),
        height: Some(height),
        thumbhash_b64,
        animated: false,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub async fn load_attachment(s: &AppState, id: &str) -> ApiResult<Option<AttachmentOut>> {
    let row: Option<AttachmentDbRow> = sqlx::query_as(
        "SELECT a.id, a.filename, a.mime, a.size, a.width, a.height, a.thumbhash_b64, a.spoiler,
                COALESCE(fh.has_preview, 0) AS has_preview
         FROM attachments a
         LEFT JOIN file_hashes fh ON fh.sha256 = a.sha256
         WHERE a.id = ?",
    )
    .bind(id)
    .fetch_optional(&s.db)
    .await?;
    Ok(row.map(AttachmentOut::from))
}

/// Batch-load ordered multi-attachments for a slice of messages (`'channel' | 'thread' | 'dm' | 'group'`).
pub async fn load_message_attachments_map(
    s: &AppState,
    message_kind: &str,
    message_ids: &[String],
) -> ApiResult<HashMap<String, Vec<AttachmentOut>>> {
    let mut map: HashMap<String, Vec<AttachmentOut>> = HashMap::new();
    if message_ids.is_empty() {
        return Ok(map);
    }

    #[derive(sqlx::FromRow)]
    struct JoinedRow {
        message_id: String,
        id: String,
        filename: String,
        mime: String,
        size: i64,
        width: Option<i64>,
        height: Option<i64>,
        thumbhash_b64: Option<String>,
        spoiler: i64,
        has_preview: i64,
    }

    let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(
        "SELECT ma.message_id, a.id, a.filename, a.mime, a.size, a.width, a.height,
                a.thumbhash_b64, a.spoiler, COALESCE(fh.has_preview, 0) AS has_preview
         FROM message_attachments ma
         JOIN attachments a ON a.id = ma.attachment_id
         LEFT JOIN file_hashes fh ON fh.sha256 = a.sha256
         WHERE ma.message_kind = ",
    );
    qb.push_bind(message_kind);
    qb.push(" AND ma.message_id IN (");
    let mut separated = qb.separated(", ");
    for mid in message_ids {
        separated.push_bind(mid);
    }
    separated.push_unseparated(") ORDER BY ma.position ASC");
    let rows: Vec<JoinedRow> = qb.build_query_as().fetch_all(&s.db).await?;
    for r in rows {
        map.entry(r.message_id.clone())
            .or_default()
            .push(AttachmentOut {
                id: r.id,
                filename: r.filename,
                mime: r.mime,
                size: r.size,
                width: r.width,
                height: r.height,
                thumbhash_b64: r.thumbhash_b64,
                spoiler: r.spoiler != 0,
                has_preview: r.has_preview != 0,
            });
    }
    Ok(map)
}

/// Normalize external scope `(scope, scope_id)` into `(db_scope, db_subscope, db_scope_id)`.
/// Note: SQLite table `attachments` has `CHECK (scope IN ('channel', 'dm'))`, so `'group'` and `'saved'`
/// map to `db_scope = "dm"` with `db_subscope = "group" | "saved"`.
pub fn normalize_attachment_scope(
    scope: &str,
    scope_id: &str,
) -> ApiResult<(&'static str, &'static str, String)> {
    match scope {
        "channel" => Ok(("channel", "", scope_id.to_string())),
        "dm" => Ok(("dm", "", scope_id.to_string())),
        "saved" => Ok(("dm", "saved", scope_id.to_string())),
        "group" => Ok(("dm", "group", scope_id.to_string())),
        _ => Err(ApiError::BadRequest(
            "scope must be 'channel', 'dm', 'saved', or 'group'",
        )),
    }
}

/// Verify that `id` was uploaded by `me` specifically for `(scope, scope_id)` and is not already bound.
pub async fn verify_owned_attachment(
    s: &AppState,
    me: &str,
    scope: &str,
    scope_id: &str,
    id: &str,
) -> ApiResult<AttachmentOut> {
    let (db_scope, db_subscope, db_scope_id) = normalize_attachment_scope(scope, scope_id)?;

    #[derive(sqlx::FromRow)]
    struct VerifyRow {
        id: String,
        filename: String,
        mime: String,
        size: i64,
        width: Option<i64>,
        height: Option<i64>,
        thumbhash_b64: Option<String>,
        spoiler: i64,
        has_preview: i64,
        uploader_id: String,
        scope: String,
        subscope: String,
        scope_id: String,
        attached_at: Option<i64>,
    }

    let row: Option<VerifyRow> = sqlx::query_as(
        "SELECT a.id, a.filename, a.mime, a.size, a.width, a.height, a.thumbhash_b64, a.spoiler,
                COALESCE(fh.has_preview, 0) AS has_preview,
                a.uploader_id, a.scope, a.subscope, a.scope_id, a.attached_at
         FROM attachments a
         LEFT JOIN file_hashes fh ON fh.sha256 = a.sha256
         WHERE a.id = ?",
    )
    .bind(id)
    .fetch_optional(&s.db)
    .await?;

    let r = row.ok_or(ApiError::NotFound)?;
    if r.uploader_id != me
        || r.scope != db_scope
        || r.subscope != db_subscope
        || r.scope_id != db_scope_id
    {
        return Err(ApiError::Forbidden(
            "attachment does not belong to this conversation",
        ));
    }
    if r.attached_at.is_some() {
        return Err(ApiError::BadRequest(
            "attachment is already linked to another message",
        ));
    }
    Ok(AttachmentOut {
        id: r.id,
        filename: r.filename,
        mime: r.mime,
        size: r.size,
        width: r.width,
        height: r.height,
        thumbhash_b64: r.thumbhash_b64,
        spoiler: r.spoiler != 0,
        has_preview: r.has_preview != 0,
    })
}

/// Merge `attachment_ids` (preferred) and legacy `attachment_id`, enforce `<= 10`, and verify ownership.
pub async fn resolve_and_verify_attachments(
    s: &AppState,
    me: &str,
    scope: &str,
    scope_id: &str,
    legacy_single: Option<&str>,
    multi: &[String],
) -> ApiResult<Vec<AttachmentOut>> {
    let mut ids: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for raw in multi {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            ids.push(trimmed.to_string());
        }
    }
    if let Some(single) = legacy_single.map(str::trim).filter(|v| !v.is_empty())
        && seen.insert(single.to_string())
    {
        ids.insert(0, single.to_string());
    }
    if ids.len() > MAX_ATTACHMENTS_PER_MESSAGE {
        return Err(ApiError::BadRequest(
            "a message can have at most 10 attachments",
        ));
    }
    let mut out = Vec::with_capacity(ids.len());
    for aid in &ids {
        out.push(verify_owned_attachment(s, me, scope, scope_id, aid).await?);
    }
    Ok(out)
}

/// Persist `message_attachments` rows and mark each attachment's `attached_at` timestamp.
pub async fn link_message_attachments(
    conn: &mut sqlx::SqliteConnection,
    message_kind: &str,
    message_id: &str,
    attachments: &[AttachmentOut],
) -> ApiResult<()> {
    if attachments.is_empty() {
        return Ok(());
    }
    let ts = now();
    for (idx, att) in attachments.iter().enumerate() {
        let claim = sqlx::query(
            "UPDATE attachments SET attached_at = ? WHERE id = ? AND attached_at IS NULL",
        )
        .bind(ts)
        .bind(&att.id)
        .execute(&mut *conn)
        .await?;
        if claim.rows_affected() != 1 {
            return Err(ApiError::BadRequest(
                "attachment is missing or already attached",
            ));
        }
        sqlx::query(
            "INSERT INTO message_attachments (message_kind, message_id, attachment_id, position)
             VALUES (?, ?, ?, ?)",
        )
        .bind(message_kind)
        .bind(message_id)
        .bind(&att.id)
        .bind(idx as i64)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

// Serialize filesystem changes with the DB reference check, including the first upload.
static CAS_WRITE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn cleanup_attachment(s: &AppState, id: &str, orphan_only: bool) -> bool {
    let removed = sqlx::query_scalar::<_, Option<String>>(
        "DELETE FROM attachments WHERE id = ? AND (? = 0 OR attached_at IS NULL) RETURNING sha256",
    )
    .bind(id)
    .bind(orphan_only)
    .fetch_optional(&s.db)
    .await;
    match removed {
        Ok(Some(Some(sha))) => cleanup_unreferenced_hash(s, &sha).await,
        Ok(Some(None)) => {
            let _ = tokio::fs::remove_file(legacy_file_path(s, id)).await;
        }
        _ => return false,
    }
    true
}

async fn cleanup_unreferenced_hash(s: &AppState, sha: &str) {
    let _guard = CAS_WRITE.lock().await;
    let paths: Option<(String, Option<String>)> = sqlx::query_as(
        "DELETE FROM file_hashes WHERE sha256 = ?1 AND NOT EXISTS
         (SELECT 1 FROM attachments WHERE sha256 = ?1) RETURNING disk_path, preview_path",
    )
    .bind(sha)
    .fetch_optional(&s.db)
    .await
    .ok()
    .flatten();
    if let Some((disk_rel, prev_rel)) = paths {
        let _ = tokio::fs::remove_file(resolve_upload_rel(s, &disk_rel)).await;
        if let Some(p) = prev_rel {
            let _ = tokio::fs::remove_file(resolve_upload_rel(s, &p)).await;
        }
    }
}

/// Clean up all attachments linked to `(message_kind, message_id)` when a message is deleted.
pub async fn cleanup_message_attachments(
    s: &AppState,
    message_kind: &str,
    message_id: &str,
    legacy_att_id: Option<&str>,
) {
    let mut ids: Vec<String> = sqlx::query_scalar(
        "SELECT attachment_id FROM message_attachments WHERE message_kind = ? AND message_id = ?",
    )
    .bind(message_kind)
    .bind(message_id)
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();
    if let Some(aid) = legacy_att_id
        && !ids.iter().any(|x| x == aid)
    {
        ids.push(aid.to_string());
    }
    let _ =
        sqlx::query("DELETE FROM message_attachments WHERE message_kind = ? AND message_id = ?")
            .bind(message_kind)
            .bind(message_id)
            .execute(&s.db)
            .await;
    for aid in ids {
        cleanup_attachment(s, &aid, false).await;
    }
}

/// Prune unattached uploads older than `max_age_secs` and any orphaned `file_hashes` entries.
pub async fn reap_orphan_uploads_older_than(s: &AppState, max_age_secs: i64) -> usize {
    let cutoff = now() - max_age_secs;
    let orphan_ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM attachments WHERE attached_at IS NULL AND created_at <= ? LIMIT 200",
    )
    .bind(cutoff)
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();

    let mut count = 0;
    for id in orphan_ids {
        count += usize::from(cleanup_attachment(s, &id, true).await);
    }

    // Also sweep any file_hashes that have zero referencing attachments.
    let dangling_hashes: Vec<String> = sqlx::query_scalar(
        "SELECT fh.sha256 FROM file_hashes fh
         LEFT JOIN attachments a ON a.sha256 = fh.sha256
         WHERE a.id IS NULL LIMIT 200",
    )
    .fetch_all(&s.db)
    .await
    .unwrap_or_default();
    for sha in dangling_hashes {
        cleanup_unreferenced_hash(s, &sha).await;
    }
    count
}

pub fn spawn_orphan_reaper(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15 * 60));
        interval.tick().await; // skip immediate boot tick
        loop {
            interval.tick().await;
            let pruned = reap_orphan_uploads_older_than(&state, ORPHAN_TTL_SECS).await;
            if pruned > 0 {
                tracing::info!("orphan upload reaper cleaned {} unattached uploads", pruned);
            }
        }
    });
}

pub async fn upload(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    mut multipart: Multipart,
) -> ApiResult<Json<AttachmentOut>> {
    s.action_limiter.check_upload(&me)?;
    let inst = crate::governance::load_instance_settings(&s).await?;
    let max_bytes =
        ((inst.max_upload_mb.clamp(1, 50) as usize) * 1024 * 1024).min(MAX_UPLOAD_BYTES);

    let mut scope: Option<String> = None;
    let mut scope_id: Option<String> = None;
    let mut spoiler = false;
    let mut raw_filename: Option<String> = None;
    let mut client_mime: Option<String> = None;
    let mut bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| ApiError::BadRequest("invalid multipart body"))?
    {
        match field.name() {
            Some("scope") => {
                scope = Some(
                    field
                        .text()
                        .await
                        .map_err(|_| ApiError::BadRequest("invalid scope"))?,
                );
            }
            Some("scope_id") => {
                scope_id = Some(
                    field
                        .text()
                        .await
                        .map_err(|_| ApiError::BadRequest("invalid scope_id"))?,
                );
            }
            Some("spoiler") => {
                let val = field.text().await.unwrap_or_default();
                spoiler = matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                );
            }
            Some("file") => {
                raw_filename = field.file_name().map(sanitize_filename);
                client_mime = field.content_type().map(str::to_string);
                let data = field
                    .bytes()
                    .await
                    .map_err(|_| ApiError::BadRequest("file too large or unreadable"))?;
                if data.is_empty() {
                    return Err(ApiError::BadRequest("empty file"));
                }
                if data.len() > max_bytes {
                    return Err(ApiError::BadRequest(
                        "file exceeds server upload size limit",
                    ));
                }
                bytes = Some(data.to_vec());
            }
            _ => {}
        }
    }

    let scope = scope.ok_or(ApiError::BadRequest("missing scope"))?;
    let scope_id = scope_id.ok_or(ApiError::BadRequest("missing scope_id"))?;
    let bytes = bytes.ok_or(ApiError::BadRequest("missing file"))?;
    let filename = raw_filename.unwrap_or_else(|| "file".to_string());
    let (db_scope, db_subscope, db_scope_id) = normalize_attachment_scope(&scope, &scope_id)?;

    let is_e2ee_blob = filename == "blob.enc"
        && client_mime
            .as_deref()
            .unwrap_or("application/octet-stream")
            .starts_with("application/octet-stream");

    // Enforce conversation-level permissions & timeout before touching disk.
    match scope.as_str() {
        "channel" => {
            let row: Option<(String, String, i64)> = sqlx::query_as(
                "SELECT c.guild_id, c.kind, g.is_encrypted
                 FROM channels c JOIN guilds g ON g.id = c.guild_id
                 WHERE c.id = ?",
            )
            .bind(&scope_id)
            .fetch_optional(&s.db)
            .await?;
            let (guild_id, kind, is_encrypted) = row.ok_or(ApiError::NotFound)?;
            if kind != "text" && kind != "voice" {
                return Err(ApiError::BadRequest("unsupported channel kind"));
            }
            crate::roles::require_channel_perm(
                &s,
                &guild_id,
                &scope_id,
                &me,
                crate::roles::PERM_VIEW_CHANNEL
                    | crate::roles::PERM_SEND_MESSAGES
                    | crate::roles::PERM_ATTACH_FILES,
                "missing Attach Files or Send Messages permission in this channel",
            )
            .await?;
            crate::roles::check_not_timed_out(&s, &guild_id, &me).await?;
            if is_encrypted != 0 && !is_e2ee_blob {
                return Err(ApiError::BadRequest("encrypted attachment required"));
            }
        }
        "dm" => crate::dm::require_dm_access(&s, &me, &scope_id).await?,
        "saved" => {
            if scope_id != me {
                return Err(ApiError::Forbidden("invalid saved messages target"));
            }
        }
        "group" => {
            let member_exists: Option<(i64,)> =
                sqlx::query_as("SELECT 1 FROM dm_group_members WHERE group_id = ? AND user_id = ?")
                    .bind(&scope_id)
                    .bind(&me)
                    .fetch_optional(&s.db)
                    .await
                    .map_err(|_| ApiError::NotFound)?;
            if member_exists.is_none() {
                return Err(ApiError::Forbidden("not a member of this group"));
            }
        }
        _ => return Err(ApiError::BadRequest("invalid upload scope")),
    }

    let id = new_id();
    let created_at = now();

    if scope != "channel" && !is_e2ee_blob {
        return Err(ApiError::BadRequest("encrypted attachment required"));
    }
    // Zero-knowledge path for PQ-E2EE blobs: store opaque ciphertext untouched without CAS deduplication.
    if is_e2ee_blob {
        let size = bytes.len() as i64;
        let mime = "application/octet-stream".to_string();
        tokio::fs::create_dir_all(&s.config.upload_dir)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        tokio::fs::write(legacy_file_path(&s, &id), &bytes)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;

        if let Err(e) = sqlx::query(
            "INSERT INTO attachments
             (id, uploader_id, filename, mime, size, scope, subscope, scope_id, spoiler, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&me)
        .bind(&filename)
        .bind(&mime)
        .bind(size)
        .bind(db_scope)
        .bind(db_subscope)
        .bind(&db_scope_id)
        .bind(i64::from(spoiler))
        .bind(created_at)
        .execute(&s.db)
        .await
        {
            let _ = tokio::fs::remove_file(legacy_file_path(&s, &id)).await;
            return Err(e.into());
        }

        return Ok(Json(AttachmentOut {
            id,
            filename,
            mime,
            size,
            width: None,
            height: None,
            thumbhash_b64: None,
            spoiler,
            has_preview: false,
        }));
    }

    // Unencrypted Autumn media pipeline: magic-byte MIME, anti-bomb guard, EXIF strip, ThumbHash, WebP preview & CAS dedup.
    let safe_mime = detect_safe_mime(&bytes, client_mime.as_deref(), &filename);
    let processed =
        tokio::task::spawn_blocking(move || process_unencrypted_media_sync(bytes, safe_mime))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))??;

    let sha256 = sha256_hex(&processed.bytes);
    let size = processed.bytes.len() as i64;

    #[derive(sqlx::FromRow)]
    struct ExistingHash {
        mime: String,
        size: i64,
        width: Option<i64>,
        height: Option<i64>,
        thumbhash_b64: Option<String>,
        has_preview: i64,
    }

    let _guard = CAS_WRITE.lock().await;
    let existing: Option<ExistingHash> = sqlx::query_as(
        "SELECT mime, size, width, height, thumbhash_b64, has_preview FROM file_hashes WHERE sha256 = ?",
    )
    .bind(&sha256)
    .fetch_optional(&s.db)
    .await?;

    let (final_mime, final_size, width, height, thumbhash_b64, has_preview) = if let Some(ex) =
        existing
    {
        (
            ex.mime,
            ex.size,
            ex.width,
            ex.height,
            ex.thumbhash_b64,
            ex.has_preview != 0,
        )
    } else {
        let cas_dir = PathBuf::from(&s.config.upload_dir).join("cas");
        tokio::fs::create_dir_all(&cas_dir)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;

        let disk_rel = cas_rel_path(&sha256);
        tokio::fs::write(resolve_upload_rel(&s, &disk_rel), &processed.bytes)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;

        let preview_rel = if let Some(ref webp) = processed.preview_webp {
            let rel = cas_preview_rel_path(&sha256);
            if tokio::fs::write(resolve_upload_rel(&s, &rel), webp)
                .await
                .is_ok()
            {
                Some(rel)
            } else {
                None
            }
        } else {
            None
        };
        let has_prev = preview_rel.is_some();

        sqlx::query(
            "INSERT OR IGNORE INTO file_hashes
             (sha256, disk_path, preview_path, mime, size, width, height, thumbhash_b64, animated, has_preview, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&sha256)
        .bind(&disk_rel)
        .bind(&preview_rel)
        .bind(&processed.mime)
        .bind(size)
        .bind(processed.width)
        .bind(processed.height)
        .bind(&processed.thumbhash_b64)
        .bind(i64::from(processed.animated))
        .bind(i64::from(has_prev))
        .bind(created_at)
        .execute(&s.db)
        .await?;

        (
            processed.mime,
            size,
            processed.width,
            processed.height,
            processed.thumbhash_b64,
            has_prev,
        )
    };

    sqlx::query(
        "INSERT INTO attachments
         (id, uploader_id, filename, mime, size, scope, subscope, scope_id, sha256, width, height, thumbhash_b64, spoiler, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&me)
    .bind(&filename)
    .bind(&final_mime)
    .bind(final_size)
    .bind(db_scope)
    .bind(db_subscope)
    .bind(&db_scope_id)
    .bind(&sha256)
    .bind(width)
    .bind(height)
    .bind(&thumbhash_b64)
    .bind(i64::from(spoiler))
    .bind(created_at)
    .execute(&s.db)
    .await?;

    Ok(Json(AttachmentOut {
        id,
        filename,
        mime: final_mime,
        size: final_size,
        width,
        height,
        thumbhash_b64,
        spoiler,
        has_preview,
    }))
}

#[derive(sqlx::FromRow)]
struct DownloadRow {
    uploader_id: String,
    filename: String,
    mime: String,
    scope: String,
    subscope: String,
    scope_id: String,
    disk_path: Option<String>,
    preview_path: Option<String>,
}

async fn authorize_download(s: &AppState, me: &str, id: &str) -> ApiResult<DownloadRow> {
    let row: Option<DownloadRow> = sqlx::query_as(
        "SELECT a.uploader_id, a.filename, a.mime, a.scope, a.subscope, a.scope_id,
                fh.disk_path, fh.preview_path
         FROM attachments a
         LEFT JOIN file_hashes fh ON fh.sha256 = a.sha256
         WHERE a.id = ?",
    )
    .bind(id)
    .fetch_optional(&s.db)
    .await?;
    let r = row.ok_or(ApiError::NotFound)?;

    let allowed = if r.uploader_id == me {
        true
    } else if r.scope == "channel" {
        let ch_guild: Option<(String,)> =
            sqlx::query_as("SELECT guild_id FROM channels WHERE id = ?")
                .bind(&r.scope_id)
                .fetch_optional(&s.db)
                .await?;
        if let Some((guild_id,)) = ch_guild {
            crate::roles::effective_channel_permissions(s, &guild_id, &r.scope_id, me)
                .await?
                .is_some_and(|p| crate::roles::has_perm(p, crate::roles::PERM_VIEW_CHANNEL))
        } else {
            false
        }
    } else if r.scope == "dm" && r.subscope == "group" {
        sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM dm_group_members WHERE group_id = ? AND user_id = ?",
        )
        .bind(&r.scope_id)
        .bind(me)
        .fetch_optional(&s.db)
        .await
        .ok()
        .flatten()
        .is_some()
    } else {
        r.scope == "dm" && r.subscope.is_empty() && r.scope_id == me
    };

    if !allowed {
        return Err(ApiError::Forbidden("you do not have access to this file"));
    }
    Ok(r)
}

/// Parse an RFC 9110 single `Range: bytes=...` header against `total_size`.
/// Returns:
/// - `Ok(Some((start, end)))` for a satisfiable single byte range (inclusive)
/// - `Ok(None)` for unrecognized units or multi-part ranges (fall back to `200 OK`)
/// - `Err(())` for unsatisfiable or malformed byte ranges (`416 Range Not Satisfiable`)
pub fn parse_byte_range(header_val: &str, total_size: u64) -> Result<Option<(u64, u64)>, ()> {
    let trimmed = header_val.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return Ok(None);
    };
    let spec = spec.trim();
    if spec.contains(',') {
        return Ok(None);
    }
    if total_size == 0 {
        return Err(());
    }
    let (left, right) = spec.split_once('-').ok_or(())?;
    let (left, right) = (left.trim(), right.trim());

    if left.is_empty() {
        let suffix: u64 = right.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total_size.saturating_sub(suffix);
        Ok(Some((start, total_size - 1)))
    } else if right.is_empty() {
        let start: u64 = left.parse().map_err(|_| ())?;
        if start >= total_size {
            return Err(());
        }
        Ok(Some((start, total_size - 1)))
    } else {
        let start: u64 = left.parse().map_err(|_| ())?;
        let end: u64 = right.parse().map_err(|_| ())?;
        if start > end || start >= total_size {
            return Err(());
        }
        Ok(Some((start, end.min(total_size - 1))))
    }
}

async fn stream_file_response(
    disk_path: PathBuf,
    mime: &str,
    disposition: Option<String>,
    req_headers: &HeaderMap,
) -> ApiResult<Response> {
    let mut file = tokio::fs::File::open(&disk_path)
        .await
        .map_err(|_| ApiError::NotFound)?;
    let total_size = file.metadata().await.map_err(|_| ApiError::NotFound)?.len();

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600"),
    );
    if let Some(disp) = disposition
        && let Ok(v) = HeaderValue::from_str(&disp)
    {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }

    if let Some(range_raw) = req_headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match parse_byte_range(range_raw, total_size) {
            Ok(Some((start, end))) => {
                let length = end - start + 1;
                file.seek(SeekFrom::Start(start))
                    .await
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_size}"))
                {
                    headers.insert(header::CONTENT_RANGE, cr);
                }
                if let Ok(cl) = HeaderValue::from_str(&length.to_string()) {
                    headers.insert(header::CONTENT_LENGTH, cl);
                }
                let stream = ReaderStream::with_capacity(file.take(length), STREAM_CHUNK_BYTES);
                return Ok((
                    StatusCode::PARTIAL_CONTENT,
                    headers,
                    Body::from_stream(stream),
                )
                    .into_response());
            }
            Ok(None) => {}
            Err(()) => {
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                    headers.insert(header::CONTENT_RANGE, cr);
                }
                return Ok(
                    (StatusCode::RANGE_NOT_SATISFIABLE, headers, Body::empty()).into_response()
                );
            }
        }
    }

    if let Ok(cl) = HeaderValue::from_str(&total_size.to_string()) {
        headers.insert(header::CONTENT_LENGTH, cl);
    }
    let stream = ReaderStream::with_capacity(file, STREAM_CHUNK_BYTES);
    Ok((StatusCode::OK, headers, Body::from_stream(stream)).into_response())
}

pub async fn download(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    req_headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let r = authorize_download(&s, &me, &id).await?;
    let path = match r.disk_path {
        Some(ref rel) => resolve_upload_rel(&s, rel),
        None => legacy_file_path(&s, &id),
    };
    let disp = format!(
        "attachment; filename=\"{}\"",
        sanitize_filename(&r.filename)
    );
    stream_file_response(path, &r.mime, Some(disp), &req_headers).await
}

pub async fn download_preview(
    State(s): State<AppState>,
    AuthUser(me): AuthUser,
    req_headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let r = authorize_download(&s, &me, &id).await?;
    if let Some(ref prev_rel) = r.preview_path {
        let prev_path = resolve_upload_rel(&s, prev_rel);
        if tokio::fs::try_exists(&prev_path).await.unwrap_or(false) {
            return stream_file_response(prev_path, "image/webp", None, &req_headers).await;
        }
    }
    let path = match r.disk_path {
        Some(ref rel) => resolve_upload_rel(&s, rel),
        None => legacy_file_path(&s, &id),
    };
    let disp = format!(
        "attachment; filename=\"{}\"",
        sanitize_filename(&r.filename)
    );
    stream_file_response(path, &r.mime, Some(disp), &req_headers).await
}
