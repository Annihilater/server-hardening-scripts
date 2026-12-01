use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::D1Database;

use crate::model::{AppError, MAX_ACTIVE_TEMP_SCRIPTS};

#[derive(Debug, Clone, Deserialize)]
pub struct ScriptRow {
    pub id: String,
    pub kind: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub config_json: String,
    pub render_mode: String,
    pub script_snapshot: Option<String>,
    pub script_sha256: String,
    pub access_token_hash: Option<String>,
    pub max_hits: Option<i64>,
    pub is_enabled: i64,
    pub hit_count: i64,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: Option<i64>,
    pub last_accessed_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct CountRow {
    cnt: i64,
}

fn j_str(v: &str) -> JsValue {
    JsValue::from_str(v)
}

fn j_i64(v: i64) -> JsValue {
    JsValue::from_f64(v as f64)
}

fn j_opt_str(v: Option<&str>) -> JsValue {
    match v {
        Some(s) => JsValue::from_str(s),
        None => JsValue::NULL,
    }
}

fn j_opt_i64(v: Option<i64>) -> JsValue {
    match v {
        Some(n) => JsValue::from_f64(n as f64),
        None => JsValue::NULL,
    }
}

fn map_d1_err(e: worker::Error) -> AppError {
    let msg = e.to_string();
    if msg.contains("UNIQUE constraint failed") {
        AppError::Conflict("a script with this slug already exists".to_string())
    } else {
        AppError::Internal(format!("database error: {msg}"))
    }
}

pub async fn health_ping(db: &D1Database) -> Result<(), AppError> {
    db.prepare("SELECT 1 AS cnt")
        .first::<CountRow>(None)
        .await
        .map_err(map_d1_err)?;
    Ok(())
}

pub async fn count_active_temp(db: &D1Database, now: i64) -> Result<i64, AppError> {
    let row = db
        .prepare("SELECT COUNT(*) AS cnt FROM scripts WHERE kind = 'temp' AND expires_at > ?1")
        .bind(&[j_i64(now)])
        .map_err(map_d1_err)?
        .first::<CountRow>(None)
        .await
        .map_err(map_d1_err)?;
    Ok(row.map(|r| r.cnt).unwrap_or(0))
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_temp_script(
    db: &D1Database,
    id: &str,
    slug: &str,
    config_json: &str,
    snapshot: &str,
    sha256: &str,
    max_hits: Option<i64>,
    now: i64,
    expires_at: i64,
) -> Result<(), AppError> {
    let active = count_active_temp(db, now).await?;
    if active >= MAX_ACTIVE_TEMP_SCRIPTS {
        return Err(AppError::TooManyRequests(
            "active temporary script quota reached; try again shortly".to_string(),
        ));
    }

    db.prepare(
        "INSERT INTO scripts (
            id, kind, slug, title, description, config_json, render_mode,
            script_snapshot, script_sha256, access_token_hash, max_hits,
            is_enabled, hit_count, version, created_at, updated_at, expires_at
         ) VALUES (
            ?1, 'temp', ?2, '', '', ?3, 'snapshot',
            ?4, ?5, NULL, ?6,
            1, 0, 1, ?7, ?7, ?8
         )",
    )
    .bind(&[
        j_str(id),
        j_str(slug),
        j_str(config_json),
        j_str(snapshot),
        j_str(sha256),
        j_opt_i64(max_hits),
        j_i64(now),
        j_i64(expires_at),
    ])
    .map_err(map_d1_err)?
    .run()
    .await
    .map_err(map_d1_err)?;

    Ok(())
}

pub async fn get_by_kind_and_slug(
    db: &D1Database,
    kind: &str,
    slug: &str,
) -> Result<Option<ScriptRow>, AppError> {
    db.prepare(
        "SELECT id, kind, slug, title, description, config_json, render_mode,
                script_snapshot, script_sha256, access_token_hash, max_hits,
                is_enabled, hit_count, version, created_at, updated_at,
                expires_at, last_accessed_at
         FROM scripts WHERE kind = ?1 AND slug = ?2",
    )
    .bind(&[j_str(kind), j_str(slug)])
    .map_err(map_d1_err)?
    .first::<ScriptRow>(None)
    .await
    .map_err(map_d1_err)
}

/// Atomically claims one hit for a burn-after-read (`max_hits IS NOT NULL`) temporary script.
/// Returns `Some(ScriptRow)` only if the script was not expired and still had remaining hits.
pub async fn claim_limited_temp_hit(
    db: &D1Database,
    slug: &str,
    now: i64,
) -> Result<Option<ScriptRow>, AppError> {
    db.prepare(
        "UPDATE scripts
         SET hit_count = hit_count + 1, last_accessed_at = ?2
         WHERE kind = 'temp' AND slug = ?1 AND expires_at > ?2
           AND max_hits IS NOT NULL AND hit_count < max_hits
         RETURNING id, kind, slug, title, description, config_json, render_mode,
                   script_snapshot, script_sha256, access_token_hash, max_hits,
                   is_enabled, hit_count, version, created_at, updated_at,
                   expires_at, last_accessed_at",
    )
    .bind(&[j_str(slug), j_i64(now)])
    .map_err(map_d1_err)?
    .first::<ScriptRow>(None)
    .await
    .map_err(map_d1_err)
}

pub async fn record_hit_async(db: D1Database, id: String, now: i64) {
    if let Ok(stmt) = db
        .prepare("UPDATE scripts SET hit_count = hit_count + 1, last_accessed_at = ?2 WHERE id = ?1")
        .bind(&[j_str(&id), j_i64(now)])
    {
        let _ = stmt.run().await;
    }
}

pub async fn list_permanent(db: &D1Database) -> Result<Vec<ScriptRow>, AppError> {
    let result = db
        .prepare(
            "SELECT id, kind, slug, title, description, config_json, render_mode,
                    script_snapshot, script_sha256, access_token_hash, max_hits,
                    is_enabled, hit_count, version, created_at, updated_at,
                    expires_at, last_accessed_at
             FROM scripts WHERE kind = 'perm' ORDER BY updated_at DESC",
        )
        .all()
        .await
        .map_err(map_d1_err)?;

    result.results::<ScriptRow>().map_err(map_d1_err)
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_permanent(
    db: &D1Database,
    id: &str,
    slug: &str,
    title: &str,
    description: &str,
    config_json: &str,
    render_mode: &str,
    snapshot: Option<&str>,
    sha256: &str,
    access_token_hash: Option<&str>,
    now: i64,
) -> Result<(), AppError> {
    db.prepare(
        "INSERT INTO scripts (
            id, kind, slug, title, description, config_json, render_mode,
            script_snapshot, script_sha256, access_token_hash, max_hits,
            is_enabled, hit_count, version, created_at, updated_at, expires_at
         ) VALUES (
            ?1, 'perm', ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, NULL,
            1, 0, 1, ?10, ?10, NULL
         )",
    )
    .bind(&[
        j_str(id),
        j_str(slug),
        j_str(title),
        j_str(description),
        j_str(config_json),
        j_str(render_mode),
        j_opt_str(snapshot),
        j_str(sha256),
        j_opt_str(access_token_hash),
        j_i64(now),
    ])
    .map_err(map_d1_err)?
    .run()
    .await
    .map_err(map_d1_err)?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn update_permanent(
    db: &D1Database,
    slug: &str,
    title: &str,
    description: &str,
    config_json: &str,
    render_mode: &str,
    snapshot: Option<&str>,
    sha256: &str,
    access_token_hash: Option<&str>,
    is_enabled: bool,
    now: i64,
    expected_version: Option<i64>,
) -> Result<Option<ScriptRow>, AppError> {
    let enabled_i = if is_enabled { 1 } else { 0 };
    if let Some(ver) = expected_version {
        db.prepare(
            "UPDATE scripts
             SET title = ?2, description = ?3, config_json = ?4, render_mode = ?5,
                 script_snapshot = ?6, script_sha256 = ?7, access_token_hash = ?8,
                 is_enabled = ?9, updated_at = ?10, version = version + 1
             WHERE kind = 'perm' AND slug = ?1 AND version = ?11
             RETURNING id, kind, slug, title, description, config_json, render_mode,
                       script_snapshot, script_sha256, access_token_hash, max_hits,
                       is_enabled, hit_count, version, created_at, updated_at,
                       expires_at, last_accessed_at",
        )
        .bind(&[
            j_str(slug),
            j_str(title),
            j_str(description),
            j_str(config_json),
            j_str(render_mode),
            j_opt_str(snapshot),
            j_str(sha256),
            j_opt_str(access_token_hash),
            j_i64(enabled_i),
            j_i64(now),
            j_i64(ver),
        ])
        .map_err(map_d1_err)?
        .first::<ScriptRow>(None)
        .await
        .map_err(map_d1_err)
    } else {
        db.prepare(
            "UPDATE scripts
             SET title = ?2, description = ?3, config_json = ?4, render_mode = ?5,
                 script_snapshot = ?6, script_sha256 = ?7, access_token_hash = ?8,
                 is_enabled = ?9, updated_at = ?10, version = version + 1
             WHERE kind = 'perm' AND slug = ?1
             RETURNING id, kind, slug, title, description, config_json, render_mode,
                       script_snapshot, script_sha256, access_token_hash, max_hits,
                       is_enabled, hit_count, version, created_at, updated_at,
                       expires_at, last_accessed_at",
        )
        .bind(&[
            j_str(slug),
            j_str(title),
            j_str(description),
            j_str(config_json),
            j_str(render_mode),
            j_opt_str(snapshot),
            j_str(sha256),
            j_opt_str(access_token_hash),
            j_i64(enabled_i),
            j_i64(now),
        ])
        .map_err(map_d1_err)?
        .first::<ScriptRow>(None)
        .await
        .map_err(map_d1_err)
    }
}

pub async fn delete_permanent(db: &D1Database, slug: &str) -> Result<bool, AppError> {
    let row = db
        .prepare("DELETE FROM scripts WHERE kind = 'perm' AND slug = ?1 RETURNING id")
        .bind(&[j_str(slug)])
        .map_err(map_d1_err)?
        .first::<serde_json::Value>(None)
        .await
        .map_err(map_d1_err)?;
    Ok(row.is_some())
}

/// Deletes expired or exhausted temporary scripts in bounded batches of 1000 rows.
pub async fn purge_expired_temp_batch(db: &D1Database, now: i64) -> Result<(), AppError> {
    db.prepare(
        "DELETE FROM scripts
         WHERE id IN (
             SELECT id FROM scripts
             WHERE kind = 'temp'
               AND (expires_at <= ?1 OR (max_hits IS NOT NULL AND hit_count >= max_hits))
             LIMIT 1000
         )",
    )
    .bind(&[j_i64(now)])
    .map_err(map_d1_err)?
    .run()
    .await
    .map_err(map_d1_err)?;
    Ok(())
}
