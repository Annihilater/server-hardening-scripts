use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::Serialize;
use worker::{Context, Date, Env, Headers, Method, Request, Response, Result};

use crate::auth::{
    constant_time_hash_matches, random_crockford_base32, random_hex, sha256_hex,
    verify_bearer_token,
};
use crate::catalog::catalog_response;
use crate::db::{self, ScriptRow};
use crate::generator::{build_preview_response, render_script};
use crate::model::{
    AccessMode, AppError, CreatePermanentRequest, CreateTempRequest, CreateTempResponse, ErrorBody,
    PermanentDetail, PermanentSummary, PreviewRequest, RenderMode, ScriptConfig,
    UpdatePermanentRequest, MAX_REQUEST_BODY_BYTES, TEMP_TTL_SECONDS,
};
use crate::validation::{
    validate_perm_slug, validate_temp_slug, validate_title_and_description,
};

fn now_unix_secs() -> i64 {
    (Date::now().as_millis() / 1000) as i64
}

fn apply_security_headers(mut resp: Response) -> Result<Response> {
    let headers = resp.headers_mut();
    headers.set("X-Content-Type-Options", "nosniff")?;
    headers.set("X-Robots-Tag", "noindex, nofollow")?;
    headers.set("Referrer-Policy", "no-referrer")?;
    headers.set("Cache-Control", "no-store")?;
    Ok(resp)
}

fn json_response<T: Serialize>(value: &T, status: u16) -> Result<Response> {
    let body = serde_json::to_string(value)
        .map_err(|e| worker::Error::RustError(format!("json encode failed: {e}")))?;
    let headers = Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;
    let resp = Response::ok(body)?.with_status(status).with_headers(headers);
    apply_security_headers(resp)
}

fn error_json_response(err: AppError) -> Result<Response> {
    let status = err.status_code();
    json_response(
        &ErrorBody {
            error: err.to_string(),
        },
        status,
    )
}

fn shell_script_response(
    script: String,
    sha256: &str,
    status: u16,
    download_filename: Option<&str>,
    expires_at: Option<i64>,
) -> Result<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", "text/x-shellscript; charset=utf-8")?;
    headers.set("X-Script-SHA256", sha256)?;
    if let Some(exp) = expires_at {
        headers.set("X-Script-Expires-At", &exp.to_string())?;
    }
    if let Some(fname) = download_filename {
        headers.set(
            "Content-Disposition",
            &format!("attachment; filename=\"{fname}.sh\""),
        )?;
    }
    let resp = Response::ok(script)?.with_status(status).with_headers(headers);
    apply_security_headers(resp)
}

/// Returns a safe-exit bash script for script-delivery error codes so `curl ... | bash`
/// never executes HTML or JSON even if the caller forgot `-f`.
fn safe_shell_error(status: u16, message: &str) -> Result<Response> {
    let sanitized = message.replace(['\'', '\n', '\r'], " ");
    let body = format!(
        "#!/usr/bin/env bash\necho '[BASTION][error] {sanitized}' >&2\nexit 1\n"
    );
    let sha = sha256_hex(&body);
    shell_script_response(body, &sha, status, None, None)
}

fn request_origin(req: &Request) -> String {
    match req.url() {
        Ok(u) => {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or("localhost");
            match u.port() {
                Some(p) => format!("{scheme}://{host}:{p}"),
                None => format!("{scheme}://{host}"),
            }
        }
        Err(_) => "https://localhost".to_string(),
    }
}

/// Blocks cross-site simple-request CSRF (`text/plain` `no-cors`) on mutating API routes.
fn enforce_json_and_same_origin(req: &Request) -> std::result::Result<(), AppError> {
    let headers = req.headers();

    let ct = headers
        .get("Content-Type")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !ct.starts_with("application/json") {
        return Err(AppError::BadRequest(
            "Content-Type must be application/json".to_string(),
        ));
    }

    if let Ok(Some(origin)) = headers.get("Origin") {
        let expected = request_origin(req);
        if origin.trim_end_matches('/') != expected.trim_end_matches('/') {
            return Err(AppError::Forbidden(
                "cross-origin write request rejected".to_string(),
            ));
        }
    }

    Ok(())
}

/// Reads request body as a stream and aborts immediately once `MAX_REQUEST_BODY_BYTES` is exceeded,
/// protecting WASM memory from chunked oversized payloads.
async fn read_bounded_json<T: DeserializeOwned>(
    req: &mut Request,
) -> std::result::Result<T, AppError> {
    if let Ok(Some(cl)) = req.headers().get("Content-Length") {
        if let Ok(len) = cl.trim().parse::<usize>() {
            if len > MAX_REQUEST_BODY_BYTES {
                return Err(AppError::PayloadTooLarge(format!(
                    "request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"
                )));
            }
        }
    }

    let mut stream = req
        .stream()
        .map_err(|_| AppError::BadRequest("missing request body".to_string()))?;
    let mut buf = Vec::with_capacity(4096);

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| AppError::BadRequest(format!("failed reading request stream: {e}")))?;
        if buf.len().saturating_add(chunk.len()) > MAX_REQUEST_BODY_BYTES {
            return Err(AppError::PayloadTooLarge(format!(
                "request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&buf)
        .map_err(|e| AppError::BadRequest(format!("invalid JSON payload: {e}")))
}

fn require_admin(req: &Request, env: &Env) -> std::result::Result<(), AppError> {
    let configured = env
        .secret("ADMIN_TOKEN")
        .ok()
        .map(|s| s.to_string())
        .or_else(|| env.var("ADMIN_TOKEN").ok().map(|v| v.to_string()));
    let auth_header = req.headers().get("Authorization").ok().flatten();
    verify_bearer_token(configured.as_deref(), auth_header.as_deref())
}

fn is_bot_or_head(req: &Request) -> bool {
    if req.method() == Method::Head {
        return true;
    }
    let ua = req
        .headers()
        .get("User-Agent")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_ascii_lowercase();
    ua.contains("bot")
        || ua.contains("spider")
        || ua.contains("crawler")
        || ua.contains("slurp")
        || ua.contains("headless")
}

fn row_to_summary(row: &ScriptRow) -> PermanentSummary {
    let parsed_cfg: Option<ScriptConfig> = serde_json::from_str(&row.config_json).ok();
    let module_count = parsed_cfg.as_ref().map(|c| c.modules.len()).unwrap_or(0);
    let render_mode = RenderMode::from_db(&row.render_mode);
    let template_drifted = if render_mode == RenderMode::Snapshot {
        parsed_cfg
            .as_ref()
            .and_then(|c| render_script(c, false, None).ok())
            .map(|r| r.sha256 != row.script_sha256)
            .unwrap_or(false)
    } else {
        false
    };

    PermanentSummary {
        slug: row.slug.clone(),
        title: row.title.clone(),
        description: row.description.clone(),
        render_mode,
        access_mode: if row.access_token_hash.is_some() {
            AccessMode::Token
        } else {
            AccessMode::Public
        },
        is_enabled: row.is_enabled != 0,
        hit_count: row.hit_count,
        version: row.version,
        created_at: row.created_at,
        updated_at: row.updated_at,
        last_accessed_at: row.last_accessed_at,
        script_sha256: row.script_sha256.clone(),
        template_drifted,
        module_count,
    }
}

fn row_to_detail(
    row: &ScriptRow,
    issued_access_token: Option<String>,
) -> std::result::Result<PermanentDetail, AppError> {
    let config: ScriptConfig = serde_json::from_str(&row.config_json)
        .map_err(|e| AppError::Internal(format!("corrupt config_json for '{}': {e}", row.slug)))?;
    let rendered = render_script(&config, false, None)?;
    let mut summary = row_to_summary(row);
    summary.template_drifted =
        summary.render_mode == RenderMode::Snapshot && rendered.sha256 != row.script_sha256;

    Ok(PermanentDetail {
        summary,
        config,
        snapshot_script: row.script_snapshot.clone(),
        current_rendered_script: rendered.script,
        current_rendered_sha256: rendered.sha256,
        issued_access_token,
    })
}

/// Top-level HTTP dispatcher for `/healthz`, `/api/*`, `/t/:id`, and `/p/:slug`.
pub async fn handle_request(mut req: Request, env: Env, ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    let method = req.method();

    // GET /healthz
    if path == "/healthz" && matches!(method, Method::Get | Method::Head) {
        let db = match env.d1("DB") {
            Ok(d) => d,
            Err(e) => return error_json_response(AppError::Internal(e.to_string())),
        };
        return match db::health_ping(&db).await {
            Ok(()) => json_response(
                &serde_json::json!({
                    "ok": true,
                    "brand": "BASTION",
                    "version": env!("CARGO_PKG_VERSION"),
                }),
                200,
            ),
            Err(e) => error_json_response(e),
        };
    }

    // GET /api/catalog
    if path == "/api/catalog" && method == Method::Get {
        return json_response(&catalog_response(), 200);
    }

    // POST /api/preview
    if path == "/api/preview" && method == Method::Post {
        return match handle_preview(&mut req).await {
            Ok(resp) => Ok(resp),
            Err(e) => error_json_response(e),
        };
    }

    // POST /api/temp
    if path == "/api/temp" && method == Method::Post {
        return match handle_create_temp(&mut req, &env).await {
            Ok(resp) => Ok(resp),
            Err(e) => error_json_response(e),
        };
    }

    // POST /api/admin/verify
    if path == "/api/admin/verify" && method == Method::Post {
        return match handle_admin_verify(&req, &env) {
            Ok(resp) => Ok(resp),
            Err(e) => error_json_response(e),
        };
    }

    // /api/permanent (GET list / POST create)
    if path == "/api/permanent" {
        return match method {
            Method::Get => match handle_list_permanent(&req, &env).await {
                Ok(resp) => Ok(resp),
                Err(e) => error_json_response(e),
            },
            Method::Post => match handle_create_permanent(&mut req, &env).await {
                Ok(resp) => Ok(resp),
                Err(e) => error_json_response(e),
            },
            _ => error_json_response(AppError::BadRequest("method not allowed".to_string())),
        };
    }

    // /api/permanent/:slug (GET / PUT / DELETE)
    if let Some(slug) = path.strip_prefix("/api/permanent/") {
        if !slug.is_empty() && !slug.contains('/') {
            return match method {
                Method::Get => match handle_get_permanent(&req, &env, slug).await {
                    Ok(resp) => Ok(resp),
                    Err(e) => error_json_response(e),
                },
                Method::Put => match handle_update_permanent(&mut req, &env, slug).await {
                    Ok(resp) => Ok(resp),
                    Err(e) => error_json_response(e),
                },
                Method::Delete => match handle_delete_permanent(&req, &env, slug).await {
                    Ok(resp) => Ok(resp),
                    Err(e) => error_json_response(e),
                },
                _ => error_json_response(AppError::BadRequest("method not allowed".to_string())),
            };
        }
    }

    // GET /t/:id (Temporary 5-min script delivery)
    if let Some(id) = path.strip_prefix("/t/") {
        if !id.is_empty() && !id.contains('/') && matches!(method, Method::Get | Method::Head) {
            return handle_serve_temp(&req, &env, &ctx, id).await;
        }
    }

    // GET /p/:slug (Permanent script delivery)
    if let Some(slug) = path.strip_prefix("/p/") {
        if !slug.is_empty() && !slug.contains('/') && matches!(method, Method::Get | Method::Head) {
            return handle_serve_permanent(&req, &env, &ctx, slug).await;
        }
    }

    // Clean 404 for unknown routes
    if path.starts_with("/api/") {
        error_json_response(AppError::NotFound("route not found".to_string()))
    } else if path.starts_with("/t/") || path.starts_with("/p/") {
        safe_shell_error(404, "script route not found")
    } else {
        let resp = Response::error("Not Found", 404)?;
        apply_security_headers(resp)
    }
}

async fn handle_preview(req: &mut Request) -> std::result::Result<Response, AppError> {
    enforce_json_and_same_origin(req)?;
    let body: PreviewRequest = read_bounded_json(req).await?;
    let rendered = render_script(&body.config, false, body.target_debian.as_deref())?;
    let dto = build_preview_response(rendered);
    json_response(&dto, 200).map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_create_temp(
    req: &mut Request,
    env: &Env,
) -> std::result::Result<Response, AppError> {
    enforce_json_and_same_origin(req)?;
    let body: CreateTempRequest = read_bounded_json(req).await?;
    let rendered = render_script(&body.config, true, None)?;
    let config_json = serde_json::to_string(&rendered.config)
        .map_err(|e| AppError::Internal(format!("config encode failed: {e}")))?;

    let db = env
        .d1("DB")
        .map_err(|e| AppError::Internal(format!("DB binding unavailable: {e}")))?;
    let now = now_unix_secs();
    let expires_at = now + TEMP_TTL_SECONDS;
    let max_hits = if body.burn_after_read { Some(1) } else { None };

    // Up to 3 retries on the vanishingly rare case of 8-char Crockford Base32 collision
    let mut chosen_slug = String::new();
    let mut last_err = None;
    for _ in 0..3 {
        let id = random_hex(16)?;
        let slug = random_crockford_base32(8)?;
        match db::insert_temp_script(
            &db,
            &id,
            &slug,
            &config_json,
            &rendered.script,
            &rendered.sha256,
            max_hits,
            now,
            expires_at,
        )
        .await
        {
            Ok(()) => {
                chosen_slug = slug;
                last_err = None;
                break;
            }
            Err(AppError::Conflict(msg)) => {
                last_err = Some(AppError::Conflict(msg));
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    if let Some(err) = last_err {
        return Err(err);
    }

    let origin = request_origin(req);
    let url = format!("{origin}/t/{chosen_slug}");
    let command = format!("curl -fsSL {url} | bash");
    let verify_command = format!(
        "curl -fsSL {url} -o /tmp/bastion.sh && echo \"{}  /tmp/bastion.sh\" | sha256sum -c - && bash /tmp/bastion.sh",
        rendered.sha256
    );
    let inspect_command =
        format!("curl -fsSL {url} -o bootstrap.sh && less bootstrap.sh && bash bootstrap.sh");

    let resp = CreateTempResponse {
        slug: chosen_slug,
        url,
        command,
        verify_command,
        inspect_command,
        sha256: rendered.sha256,
        created_at: now,
        expires_at,
        ttl_seconds: TEMP_TTL_SECONDS,
        max_hits,
    };

    json_response(&resp, 201).map_err(|e| AppError::Internal(e.to_string()))
}

fn handle_admin_verify(req: &Request, env: &Env) -> std::result::Result<Response, AppError> {
    if let Ok(Some(origin)) = req.headers().get("Origin") {
        let expected = request_origin(req);
        if origin.trim_end_matches('/') != expected.trim_end_matches('/') {
            return Err(AppError::Forbidden(
                "cross-origin auth request rejected".to_string(),
            ));
        }
    }
    require_admin(req, env)?;
    json_response(&serde_json::json!({ "authenticated": true }), 200)
        .map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_list_permanent(
    req: &Request,
    env: &Env,
) -> std::result::Result<Response, AppError> {
    require_admin(req, env)?;
    let db = env
        .d1("DB")
        .map_err(|e| AppError::Internal(format!("DB binding unavailable: {e}")))?;
    let rows = db::list_permanent(&db).await?;
    let items: Vec<PermanentSummary> = rows.iter().map(row_to_summary).collect();
    json_response(&serde_json::json!({ "items": items }), 200)
        .map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_get_permanent(
    req: &Request,
    env: &Env,
    raw_slug: &str,
) -> std::result::Result<Response, AppError> {
    require_admin(req, env)?;
    let slug = validate_perm_slug(raw_slug)?;
    let db = env
        .d1("DB")
        .map_err(|e| AppError::Internal(format!("DB binding unavailable: {e}")))?;
    let row = db::get_by_kind_and_slug(&db, "perm", &slug)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("permanent script '{slug}' not found")))?;
    let detail = row_to_detail(&row, None)?;
    json_response(&detail, 200).map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_create_permanent(
    req: &mut Request,
    env: &Env,
) -> std::result::Result<Response, AppError> {
    enforce_json_and_same_origin(req)?;
    require_admin(req, env)?;
    let body: CreatePermanentRequest = read_bounded_json(req).await?;
    let slug = validate_perm_slug(&body.slug)?;
    let title = if body.title.trim().is_empty() {
        slug.clone()
    } else {
        body.title.trim().to_string()
    };
    let description = body.description.trim().to_string();
    validate_title_and_description(&title, &description)?;

    let rendered = render_script(&body.config, true, None)?;
    let config_json = serde_json::to_string(&rendered.config)
        .map_err(|e| AppError::Internal(format!("config encode failed: {e}")))?;

    let snapshot = match body.render_mode {
        RenderMode::Snapshot => Some(rendered.script.as_str()),
        RenderMode::Dynamic => None,
    };

    let (issued_token, token_hash) = match body.access_mode {
        AccessMode::Token => {
            let tok = random_crockford_base32(24)?;
            let hash = sha256_hex(&tok);
            (Some(tok), Some(hash))
        }
        AccessMode::Public => (None, None),
    };

    let db = env
        .d1("DB")
        .map_err(|e| AppError::Internal(format!("DB binding unavailable: {e}")))?;
    let now = now_unix_secs();
    let id = random_hex(16)?;

    db::insert_permanent(
        &db,
        &id,
        &slug,
        &title,
        &description,
        &config_json,
        body.render_mode.as_str(),
        snapshot,
        &rendered.sha256,
        token_hash.as_deref(),
        now,
    )
    .await?;

    let row = db::get_by_kind_and_slug(&db, "perm", &slug)
        .await?
        .ok_or_else(|| AppError::Internal("inserted permanent script missing".to_string()))?;
    let detail = row_to_detail(&row, issued_token)?;
    json_response(&detail, 201).map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_update_permanent(
    req: &mut Request,
    env: &Env,
    raw_slug: &str,
) -> std::result::Result<Response, AppError> {
    enforce_json_and_same_origin(req)?;
    require_admin(req, env)?;
    let slug = validate_perm_slug(raw_slug)?;
    let body: UpdatePermanentRequest = read_bounded_json(req).await?;

    let db = env
        .d1("DB")
        .map_err(|e| AppError::Internal(format!("DB binding unavailable: {e}")))?;
    let existing = db::get_by_kind_and_slug(&db, "perm", &slug)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("permanent script '{slug}' not found")))?;

    if let Some(exp_ver) = body.expected_version {
        if exp_ver != existing.version {
            return Err(AppError::Conflict(
                "version conflict: script was modified in another session; reload and retry"
                    .to_string(),
            ));
        }
    }

    let title = body
        .title
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| existing.title.clone());
    let description = body
        .description
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| existing.description.clone());
    validate_title_and_description(&title, &description)?;

    let existing_cfg: ScriptConfig = serde_json::from_str(&existing.config_json)
        .map_err(|e| AppError::Internal(format!("corrupt existing config_json: {e}")))?;
    let next_cfg_input = body.config.unwrap_or(existing_cfg);
    let rendered = render_script(&next_cfg_input, true, None)?;
    let config_json = serde_json::to_string(&rendered.config)
        .map_err(|e| AppError::Internal(format!("config encode failed: {e}")))?;

    let next_mode = body
        .render_mode
        .unwrap_or_else(|| RenderMode::from_db(&existing.render_mode));

    let (next_snapshot, next_sha) = match next_mode {
        RenderMode::Dynamic => (None, rendered.sha256.clone()),
        RenderMode::Snapshot => {
            let should_re_render = body.refresh_snapshot
                || existing.script_snapshot.is_none()
                || existing.render_mode != "snapshot"
                || config_json != existing.config_json;
            if should_re_render {
                (Some(rendered.script.clone()), rendered.sha256.clone())
            } else {
                (existing.script_snapshot.clone(), existing.script_sha256.clone())
            }
        }
    };

    let current_access = if existing.access_token_hash.is_some() {
        AccessMode::Token
    } else {
        AccessMode::Public
    };
    let next_access = body.access_mode.unwrap_or(current_access);
    let (issued_token, next_token_hash) = match next_access {
        AccessMode::Public => (None, None),
        AccessMode::Token => {
            if body.rotate_token || existing.access_token_hash.is_none() {
                let tok = random_crockford_base32(24)?;
                let hash = sha256_hex(&tok);
                (Some(tok), Some(hash))
            } else {
                (None, existing.access_token_hash.clone())
            }
        }
    };

    let is_enabled = body.is_enabled.unwrap_or(existing.is_enabled != 0);
    let now = now_unix_secs();

    let updated = db::update_permanent(
        &db,
        &slug,
        &title,
        &description,
        &config_json,
        next_mode.as_str(),
        next_snapshot.as_deref(),
        &next_sha,
        next_token_hash.as_deref(),
        is_enabled,
        now,
        body.expected_version,
    )
    .await?
    .ok_or_else(|| {
        AppError::Conflict("concurrent modification detected; please reload".to_string())
    })?;

    let detail = row_to_detail(&updated, issued_token)?;
    json_response(&detail, 200).map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_delete_permanent(
    req: &Request,
    env: &Env,
    raw_slug: &str,
) -> std::result::Result<Response, AppError> {
    if let Ok(Some(origin)) = req.headers().get("Origin") {
        let expected = request_origin(req);
        if origin.trim_end_matches('/') != expected.trim_end_matches('/') {
            return Err(AppError::Forbidden(
                "cross-origin delete request rejected".to_string(),
            ));
        }
    }
    require_admin(req, env)?;
    let slug = validate_perm_slug(raw_slug)?;
    let db = env
        .d1("DB")
        .map_err(|e| AppError::Internal(format!("DB binding unavailable: {e}")))?;
    let deleted = db::delete_permanent(&db, &slug).await?;
    if !deleted {
        return Err(AppError::NotFound(format!(
            "permanent script '{slug}' not found"
        )));
    }
    let resp = Response::empty()
        .map_err(|e| AppError::Internal(e.to_string()))?
        .with_status(204);
    apply_security_headers(resp).map_err(|e| AppError::Internal(e.to_string()))
}

async fn handle_serve_temp(
    req: &Request,
    env: &Env,
    ctx: &Context,
    raw_id: &str,
) -> Result<Response> {
    let slug = match validate_temp_slug(raw_id) {
        Ok(s) => s,
        Err(_) => return safe_shell_error(404, "temporary script not found"),
    };
    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(_) => return safe_shell_error(500, "database binding unavailable"),
    };
    let now = now_unix_secs();

    let row = match db::get_by_kind_and_slug(&db, "temp", &slug).await {
        Ok(Some(r)) => r,
        Ok(None) => return safe_shell_error(404, "temporary script not found"),
        Err(_) => return safe_shell_error(500, "database read error"),
    };

    if row.expires_at.map(|exp| now >= exp).unwrap_or(true) {
        return safe_shell_error(
            410,
            "temporary script expired (5 minute TTL). Please regenerate from BASTION web UI.",
        );
    }

    let served_row = if let Some(max_hits) = row.max_hits {
        if row.hit_count >= max_hits {
            return safe_shell_error(
                410,
                "burn-after-read temporary script has already been consumed.",
            );
        }
        if req.method() == Method::Head {
            row
        } else {
            match db::claim_limited_temp_hit(&db, &slug, now).await {
                Ok(Some(claimed)) => claimed,
                Ok(None) => {
                    return safe_shell_error(
                        410,
                        "burn-after-read temporary script has already been consumed or expired.",
                    );
                }
                Err(_) => return safe_shell_error(500, "failed to claim burn-after-read script"),
            }
        }
    } else {
        if !is_bot_or_head(req) {
            if let Ok(bg_db) = env.d1("DB") {
                ctx.wait_until(db::record_hit_async(bg_db, row.id.clone(), now));
            }
        }
        row
    };

    let script = match served_row.script_snapshot {
        Some(s) => s,
        None => return safe_shell_error(500, "temporary script snapshot missing"),
    };

    let url = req.url()?;
    let dl = url
        .query_pairs()
        .any(|(k, v)| k == "dl" && (v == "1" || v == "true"));
    let filename = if dl {
        Some(format!("bastion-{slug}"))
    } else {
        None
    };

    shell_script_response(
        script,
        &served_row.script_sha256,
        200,
        filename.as_deref(),
        served_row.expires_at,
    )
}

async fn handle_serve_permanent(
    req: &Request,
    env: &Env,
    ctx: &Context,
    raw_slug: &str,
) -> Result<Response> {
    let slug = match validate_perm_slug(raw_slug) {
        Ok(s) => s,
        Err(_) => return safe_shell_error(404, "permanent script not found"),
    };
    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(_) => return safe_shell_error(500, "database binding unavailable"),
    };

    let row = match db::get_by_kind_and_slug(&db, "perm", &slug).await {
        Ok(Some(r)) => r,
        Ok(None) => return safe_shell_error(404, "permanent script not found"),
        Err(_) => return safe_shell_error(500, "database read error"),
    };

    if row.is_enabled == 0 {
        return safe_shell_error(403, "this permanent script is currently disabled");
    }

    let url = req.url()?;
    if let Some(expected_hash) = row.access_token_hash.as_deref() {
        let provided = url
            .query_pairs()
            .find(|(k, _)| k == "k")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        if provided.is_empty() || !constant_time_hash_matches(expected_hash, &provided) {
            return safe_shell_error(
                403,
                "access token required or invalid (?k=<token>)",
            );
        }
    }

    let (script, sha256) = match RenderMode::from_db(&row.render_mode) {
        RenderMode::Snapshot => match row.script_snapshot.clone() {
            Some(s) => (s, row.script_sha256.clone()),
            None => return safe_shell_error(500, "permanent script snapshot missing"),
        },
        RenderMode::Dynamic => {
            let cfg: ScriptConfig = match serde_json::from_str(&row.config_json) {
                Ok(c) => c,
                Err(_) => return safe_shell_error(500, "stored permanent config is invalid"),
            };
            match render_script(&cfg, true, None) {
                Ok(rendered) => (rendered.script, rendered.sha256),
                Err(_) => return safe_shell_error(500, "failed rendering dynamic script"),
            }
        }
    };

    let now = now_unix_secs();
    if !is_bot_or_head(req) {
        if let Ok(bg_db) = env.d1("DB") {
            ctx.wait_until(db::record_hit_async(bg_db, row.id.clone(), now));
        }
    }

    let dl = url
        .query_pairs()
        .any(|(k, v)| k == "dl" && (v == "1" || v == "true"));
    let filename = if dl {
        Some(format!("bastion-{slug}"))
    } else {
        None
    };

    shell_script_response(script, &sha256, 200, filename.as_deref(), None)
}
