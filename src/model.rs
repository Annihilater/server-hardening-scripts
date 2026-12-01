use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const TEMP_TTL_SECONDS: i64 = 300;
pub const MAX_ACTIVE_TEMP_SCRIPTS: i64 = 500;
pub const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024;
pub const MIN_ADMIN_TOKEN_LEN: usize = 24;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("gone: {0}")]
    Gone(String),
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),
    #[error("too many requests: {0}")]
    TooManyRequests(String),
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Gone(_) => 410,
            Self::PayloadTooLarge(_) => 413,
            Self::TooManyRequests(_) => 429,
            Self::ServiceUnavailable(_) => 503,
            Self::Internal(_) => 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScriptConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub options: ScriptOptions,
}

impl Default for ScriptConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            modules: Vec::new(),
            options: ScriptOptions::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ScriptOptions {
    pub enable_log_file: bool,
    pub timezone: String,
    pub swap_size_gb: u8,
    pub hostname: String,
    pub enable_bbr: bool,
    pub fail2ban_maxretry: u8,
    pub fail2ban_findtime: String,
    pub fail2ban_bantime: String,
    pub set_default_shell_zsh: bool,
    pub zsh_plugins: Vec<String>,
    pub docker_log_rotation: bool,
    pub docker_ufw_hardening: bool,
    pub node_version: String,
    pub enable_corepack: bool,
    pub install_uv: bool,
    pub conda_distro: String,
    pub conda_auto_activate_base: bool,
    pub continue_on_cli_error: bool,
    pub ssh_port: u16,
    pub ssh_keepalive: bool,
    pub strip_cloud_init_root_restriction: bool,
    pub ssh_public_keys: Vec<String>,
    pub ufw_keep_current_ssh_port: bool,
    pub ufw_extra_ports: Vec<String>,
}

impl Default for ScriptOptions {
    fn default() -> Self {
        Self {
            enable_log_file: true,
            timezone: "Asia/Shanghai".to_string(),
            swap_size_gb: 2,
            hostname: String::new(),
            enable_bbr: true,
            fail2ban_maxretry: 3,
            fail2ban_findtime: "10m".to_string(),
            fail2ban_bantime: "1h".to_string(),
            set_default_shell_zsh: true,
            zsh_plugins: vec![
                "zsh-autosuggestions".to_string(),
                "zsh-syntax-highlighting".to_string(),
            ],
            docker_log_rotation: true,
            docker_ufw_hardening: false,
            node_version: "lts/*".to_string(),
            enable_corepack: false,
            install_uv: true,
            conda_distro: "miniforge".to_string(),
            conda_auto_activate_base: false,
            continue_on_cli_error: true,
            ssh_port: 22,
            ssh_keepalive: true,
            strip_cloud_init_root_restriction: true,
            ssh_public_keys: Vec::new(),
            ufw_keep_current_ssh_port: true,
            ufw_extra_ports: vec!["80/tcp".to_string(), "443/tcp".to_string()],
        }
    }
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RenderMode {
    #[default]
    Dynamic,
    Snapshot,
}

impl RenderMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dynamic => "dynamic",
            Self::Snapshot => "snapshot",
        }
    }

    pub fn from_db(value: &str) -> Self {
        match value {
            "snapshot" => Self::Snapshot,
            _ => Self::Dynamic,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    #[default]
    Public,
    Token,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedSshKey {
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: String,
    pub normalized: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightCheck {
    pub level: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewRequest {
    pub config: ScriptConfig,
    #[serde(default)]
    pub target_debian: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewResponse {
    pub script: String,
    pub sha256: String,
    pub line_count: usize,
    pub byte_size: usize,
    pub resolved_modules: Vec<String>,
    pub auto_added_deps: BTreeMap<String, Vec<String>>,
    pub preflight_checks: Vec<PreflightCheck>,
    pub touched_files: Vec<String>,
    pub parsed_ssh_keys: Vec<ParsedSshKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTempRequest {
    pub config: ScriptConfig,
    #[serde(default)]
    pub burn_after_read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTempResponse {
    pub slug: String,
    pub url: String,
    pub command: String,
    pub verify_command: String,
    pub inspect_command: String,
    pub sha256: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub ttl_seconds: i64,
    pub max_hits: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePermanentRequest {
    pub slug: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub render_mode: RenderMode,
    #[serde(default)]
    pub access_mode: AccessMode,
    pub config: ScriptConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePermanentRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub render_mode: Option<RenderMode>,
    #[serde(default)]
    pub access_mode: Option<AccessMode>,
    #[serde(default)]
    pub rotate_token: bool,
    #[serde(default)]
    pub refresh_snapshot: bool,
    #[serde(default)]
    pub is_enabled: Option<bool>,
    #[serde(default)]
    pub config: Option<ScriptConfig>,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermanentSummary {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub render_mode: RenderMode,
    pub access_mode: AccessMode,
    pub is_enabled: bool,
    pub hit_count: i64,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_accessed_at: Option<i64>,
    pub script_sha256: String,
    pub template_drifted: bool,
    pub module_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermanentDetail {
    pub summary: PermanentSummary,
    pub config: ScriptConfig,
    pub snapshot_script: Option<String>,
    pub current_rendered_script: String,
    pub current_rendered_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_access_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody {
    pub error: String,
}
