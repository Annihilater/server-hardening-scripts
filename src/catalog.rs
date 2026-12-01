use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::model::{AppError, ScriptOptions};

#[derive(Debug, Clone, Serialize)]
pub struct PhaseInfo {
    pub num: u8,
    pub id: &'static str,
    pub title: &'static str,
    pub desc: &'static str,
    pub compact: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleInfo {
    pub id: &'static str,
    pub phase: u8,
    pub name: &'static str,
    pub desc: &'static str,
    pub deps: &'static [&'static str],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deb11_note: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PresetInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub modules: &'static [&'static str],
}

#[derive(Debug, Clone, Serialize)]
pub struct CatalogResponse {
    pub brand: &'static str,
    pub version: &'static str,
    pub temp_ttl_seconds: i64,
    pub phases: &'static [PhaseInfo],
    pub modules: &'static [ModuleInfo],
    pub presets: &'static [PresetInfo],
    pub default_options: ScriptOptions,
}

#[derive(Debug, Clone)]
pub struct ResolvedModules {
    pub ordered: Vec<String>,
    pub effective_set: BTreeSet<String>,
    pub auto_added_deps: BTreeMap<String, Vec<String>>,
}

pub const PHASES: &[PhaseInfo] = &[
    PhaseInfo {
        num: 1,
        id: "phase1",
        title: "系统基础、内核与防爆破",
        desc: "更新补丁、Swap 防 OOM、内核参数与 nftables Fail2ban",
        compact: false,
    },
    PhaseInfo {
        num: 2,
        id: "phase2",
        title: "常用命令行工具",
        desc: "自动合并为单条 apt-get install 提速执行",
        compact: true,
    },
    PhaseInfo {
        num: 3,
        id: "phase3",
        title: "Shell 环境",
        desc: "先于运行时与 AI CLI 安装，确保 .zshrc 统一写入 PATH",
        compact: false,
    },
    PhaseInfo {
        num: 4,
        id: "phase4",
        title: "容器与开发运行环境",
        desc: "支持 x86_64 与 aarch64，兼容 set -u 与 Debian PEP 668",
        compact: false,
    },
    PhaseInfo {
        num: 5,
        id: "phase5",
        title: "AI 与效率 CLI 工具",
        desc: "下载至临时文件再执行，带超时重试与可选单工具容错继续",
        compact: false,
    },
    PhaseInfo {
        num: 6,
        id: "phase6",
        title: "网络收口、SSH 专属加固与终态校验",
        desc: "最后执行以防半途锁死，强制校验非受限 root 公钥与 sshd -T 生效态",
        compact: false,
    },
];

pub const MODULES: &[ModuleInfo] = &[
    // Phase 1
    ModuleInfo {
        id: "sys_update",
        phase: 1,
        name: "系统更新与自动安全补丁",
        desc: "全量非交互更新、DPkg 锁等待 300s、保护 ssh 不被 needrestart 熔断",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "swap_setup",
        phase: 1,
        name: "Swap 自动创建",
        desc: "小内存云主机自动建 /swapfile 并设 swappiness=10",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "hostname_setup",
        phase: 1,
        name: "Hostname 配置",
        desc: "设置主机名并幂等写入 /etc/hosts 避免本地解析警告",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "sysctl_hardening",
        phase: 1,
        name: "内核网络与进程加固",
        desc: "rp_filter、syncookies、kptr/dmesg/ptrace 加固与可选 BBR",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "fail2ban",
        phase: 1,
        name: "Fail2ban 防爆破",
        desc: "补齐 python3-systemd 与 nftables-multiport，自动联动 SSH 端口",
        deps: &[],
        deb11_note: None,
    },
    // Phase 2
    ModuleInfo {
        id: "pkg_wget",
        phase: 2,
        name: "wget",
        desc: "文件下载",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_curl",
        phase: 2,
        name: "curl",
        desc: "HTTP 客户端",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_vim",
        phase: 2,
        name: "vim",
        desc: "终端编辑器",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_htop",
        phase: 2,
        name: "htop",
        desc: "进程监控",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_btop",
        phase: 2,
        name: "btop",
        desc: "现代资源监控",
        deps: &[],
        deb11_note: Some("Debian 11 官方源不含 btop，脚本会自动检测并安全跳过"),
    },
    ModuleInfo {
        id: "pkg_iperf3",
        phase: 2,
        name: "iperf3",
        desc: "网络带宽测速",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_git",
        phase: 2,
        name: "git",
        desc: "版本控制",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_zsh",
        phase: 2,
        name: "zsh",
        desc: "Z Shell",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_tmux",
        phase: 2,
        name: "tmux",
        desc: "终端复用",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_jq",
        phase: 2,
        name: "jq",
        desc: "JSON 处理",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_ripgrep",
        phase: 2,
        name: "ripgrep",
        desc: "高速文本检索",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "pkg_build_essential",
        phase: 2,
        name: "build-essential",
        desc: "GCC 编译工具链",
        deps: &[],
        deb11_note: None,
    },
    // Phase 3
    ModuleInfo {
        id: "oh_my_zsh",
        phase: 3,
        name: "Oh My Zsh",
        desc: "非交互安装，自动保护原有 .zshrc 并支持白名单插件与默认切换 zsh",
        deps: &["pkg_zsh", "pkg_git", "pkg_curl"],
        deb11_note: None,
    },
    // Phase 4
    ModuleInfo {
        id: "docker",
        phase: 4,
        name: "Docker + Compose",
        desc: "官方脚本 root 免 sudo 安装，内置容器日志轮转限制防爆盘",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "nvm_node",
        phase: 4,
        name: "NVM + Node.js",
        desc: "自动写入 .bashrc/.zshrc，兼容 set -u 与 Node 25+ Corepack",
        deps: &["pkg_curl", "pkg_git"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "python_sys",
        phase: 4,
        name: "Python 3 系统环境",
        desc: "python3、pip、venv、dev 与 pipx，可选安装高速 uv",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "conda_env",
        phase: 4,
        name: "Miniconda / Miniforge",
        desc: "按 uname -m 自动匹配架构，支持切 Miniforge 规避商业 ToS",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    // Phase 5
    ModuleInfo {
        id: "cli_herdr",
        phase: 5,
        name: "Herdr",
        desc: "herdr.dev/install.sh (sh)",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "cli_pi",
        phase: 5,
        name: "Pi",
        desc: "pi.dev/install.sh (sh)",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "cli_claude",
        phase: 5,
        name: "Claude Code",
        desc: "claude.ai/install.sh (bash)",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "cli_codex",
        phase: 5,
        name: "Codex CLI",
        desc: "chatgpt.com/codex/install.sh (sh)",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "cli_grok",
        phase: 5,
        name: "Grok CLI",
        desc: "x.ai/cli/install.sh (bash)",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    ModuleInfo {
        id: "cli_agy",
        phase: 5,
        name: "AGY CLI",
        desc: "antigravity.google/cli/install.sh (bash)",
        deps: &["pkg_curl"],
        deb11_note: None,
    },
    // Phase 6
    ModuleInfo {
        id: "ufw_firewall",
        phase: 6,
        name: "UFW 防火墙",
        desc: "自动识别活跃 SSH 端口，改端口过渡期默认保留旧端口防断连",
        deps: &[],
        deb11_note: None,
    },
    ModuleInfo {
        id: "ssh_hardening",
        phase: 6,
        name: "SSH 仅 root 密钥登录",
        desc: "强制 AllowUsers root、禁用密码、版本自适应与 sshd -T 断言回滚",
        deps: &[],
        deb11_note: Some("Debian 11 (OpenSSH 8.4) 自动降级为 ChallengeResponseAuthentication no"),
    },
    ModuleInfo {
        id: "disable_non_root_accounts",
        phase: 6,
        name: "锁定非 root 普通账户",
        desc: "在 SSH 校验通过后锁定 UID 1000..59999 交互账户防止镜像残留",
        deps: &[],
        deb11_note: None,
    },
];

pub const PRESETS: &[PresetInfo] = &[
    PresetInfo {
        id: "hardening",
        name: "仅安全加固",
        desc: "更新、Swap、内核加固、Fail2ban、UFW 与仅 root 密钥 SSH",
        modules: &[
            "sys_update",
            "swap_setup",
            "sysctl_hardening",
            "fail2ban",
            "ufw_firewall",
            "ssh_hardening",
        ],
    },
    PresetInfo {
        id: "devbox",
        name: "标准开发机",
        desc: "安全加固 + 全部常用工具 + Oh My Zsh + Docker/Node/Python/Conda + Claude/Codex",
        modules: &[
            "sys_update",
            "swap_setup",
            "sysctl_hardening",
            "fail2ban",
            "pkg_wget",
            "pkg_curl",
            "pkg_vim",
            "pkg_htop",
            "pkg_btop",
            "pkg_iperf3",
            "pkg_git",
            "pkg_zsh",
            "oh_my_zsh",
            "docker",
            "nvm_node",
            "python_sys",
            "conda_env",
            "cli_claude",
            "cli_codex",
            "ufw_firewall",
            "ssh_hardening",
        ],
    },
    PresetInfo {
        id: "ai_full",
        name: "AI 全家桶",
        desc: "全量安全加固、容器运行时与全部 6 款 AI/开发 CLI 工具",
        modules: &[
            "sys_update",
            "swap_setup",
            "hostname_setup",
            "sysctl_hardening",
            "fail2ban",
            "pkg_wget",
            "pkg_curl",
            "pkg_vim",
            "pkg_htop",
            "pkg_btop",
            "pkg_iperf3",
            "pkg_git",
            "pkg_zsh",
            "pkg_tmux",
            "pkg_jq",
            "oh_my_zsh",
            "docker",
            "nvm_node",
            "python_sys",
            "conda_env",
            "cli_herdr",
            "cli_pi",
            "cli_claude",
            "cli_codex",
            "cli_grok",
            "cli_agy",
            "ufw_firewall",
            "ssh_hardening",
            "disable_non_root_accounts",
        ],
    },
    PresetInfo {
        id: "docker_edge",
        name: "极简容器节点",
        desc: "安全基线 + BBR + Swap + Docker Compose",
        modules: &[
            "sys_update",
            "swap_setup",
            "sysctl_hardening",
            "fail2ban",
            "pkg_curl",
            "pkg_htop",
            "docker",
            "ufw_firewall",
            "ssh_hardening",
        ],
    },
];

pub fn find_module(id: &str) -> Option<&'static ModuleInfo> {
    MODULES.iter().find(|m| m.id == id)
}

pub fn catalog_response() -> CatalogResponse {
    CatalogResponse {
        brand: "BASTION",
        version: env!("CARGO_PKG_VERSION"),
        temp_ttl_seconds: crate::model::TEMP_TTL_SECONDS,
        phases: PHASES,
        modules: MODULES,
        presets: PRESETS,
        default_options: ScriptOptions::default(),
    }
}

pub fn resolve_modules(
    requested: &[String],
    require_non_empty: bool,
) -> Result<ResolvedModules, AppError> {
    if require_non_empty && requested.is_empty() {
        return Err(AppError::BadRequest(
            "at least one module must be selected".to_string(),
        ));
    }
    if requested.len() > MODULES.len() * 2 {
        return Err(AppError::BadRequest("too many modules provided".to_string()));
    }

    let mut manual_set = BTreeSet::new();
    for id in requested {
        if find_module(id).is_none() {
            return Err(AppError::BadRequest(format!("unknown module id: {id}")));
        }
        manual_set.insert(id.as_str());
    }

    let mut effective_set: BTreeSet<String> = manual_set.iter().map(|s| (*s).to_string()).collect();
    let mut auto_added: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    fn expand(
        mod_id: &str,
        root_name: &str,
        manual_set: &BTreeSet<&str>,
        effective_set: &mut BTreeSet<String>,
        auto_added: &mut BTreeMap<String, BTreeSet<String>>,
    ) {
        if let Some(info) = find_module(mod_id) {
            for dep in info.deps {
                effective_set.insert((*dep).to_string());
                if !manual_set.contains(dep) {
                    auto_added
                        .entry((*dep).to_string())
                        .or_default()
                        .insert(root_name.to_string());
                }
                expand(dep, root_name, manual_set, effective_set, auto_added);
            }
        }
    }

    for &id in &manual_set {
        if let Some(info) = find_module(id) {
            expand(
                id,
                info.name,
                &manual_set,
                &mut effective_set,
                &mut auto_added,
            );
        }
    }

    // Preserve canonical phase/catalog order
    let ordered = MODULES
        .iter()
        .filter(|m| effective_set.contains(m.id))
        .map(|m| m.id.to_string())
        .collect();

    let auto_added_deps = auto_added
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    Ok(ResolvedModules {
        ordered,
        effective_set,
        auto_added_deps,
    })
}
