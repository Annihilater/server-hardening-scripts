use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::auth::sha256_hex;
use crate::catalog::{resolve_modules, ResolvedModules};
use crate::model::{AppError, ParsedSshKey, PreflightCheck, PreviewResponse, ScriptConfig};
use crate::validation::{sh_single_quote, validate_and_normalize_config};

pub struct RenderOutput {
    pub config: ScriptConfig,
    pub resolved: ResolvedModules,
    pub parsed_ssh_keys: Vec<ParsedSshKey>,
    pub script: String,
    pub sha256: String,
    pub preflight_checks: Vec<PreflightCheck>,
    pub touched_files: Vec<String>,
}

pub fn render_script(
    input: &ScriptConfig,
    require_non_empty: bool,
    target_debian_preview: Option<&str>,
) -> Result<RenderOutput, AppError> {
    let (config, parsed_ssh_keys) = validate_and_normalize_config(input)?;
    let resolved = resolve_modules(&config.modules, require_non_empty)?;
    let effective = &resolved.effective_set;
    let o = &config.options;

    let mut out = String::with_capacity(12 * 1024);

    // Header & atomic main() wrapper
    writeln!(out, "#!/usr/bin/env bash").ok();
    writeln!(
        out,
        "# ============================================================================"
    )
    .ok();
    writeln!(
        out,
        "# BASTION — Deterministic Debian 11/12/13 Hardening & Provisioning Script"
    )
    .ok();
    writeln!(
        out,
        "# Generator: bastion-worker v{} | Modules: {}",
        env!("CARGO_PKG_VERSION"),
        resolved.ordered.len()
    )
    .ok();
    writeln!(
        out,
        "# ============================================================================"
    )
    .ok();
    writeln!(out, "set -euo pipefail").ok();
    writeln!(out, "umask 022").ok();
    writeln!(out).ok();
    writeln!(out, "main() {{").ok();

    // Phase 0: Root check FIRST (before touching /var/log)
    writeln!(out, "  # === Phase 0: 全局前置保护与公共函数 ===").ok();
    writeln!(
        out,
        r#"  if [[ "${{EUID:-$(id -u)}}" -ne 0 ]]; then
    echo "[BASTION][fatal] 请使用 root 用户执行本脚本（当前 UID=${{EUID:-$(id -u)}}）。" >&2
    exit 1
  fi"#
    )
    .ok();
    writeln!(out).ok();

    // Color helpers & logging
    writeln!(
        out,
        r#"  USE_COLOR=0
  [[ -t 1 ]] && USE_COLOR=1
  c_amber() {{ if [[ "${{USE_COLOR:-0}}" -eq 1 ]]; then printf '\033[1;33m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }}
  c_green() {{ if [[ "${{USE_COLOR:-0}}" -eq 1 ]]; then printf '\033[0;32m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }}
  c_red()   {{ if [[ "${{USE_COLOR:-0}}" -eq 1 ]]; then printf '\033[0;31m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }}
  c_dim()   {{ if [[ "${{USE_COLOR:-0}}" -eq 1 ]]; then printf '\033[0;90m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }}

  CURRENT_STEP="Phase 0: bootstrap"
  LOG_FILE=""
  LOG_PIPE_DIR=""
  TEE_PID=""
  local FAILED_CLIS=()

  cleanup_and_exit() {{
    local rc=$?
    if [[ -n "${{TEE_PID:-}}" ]]; then
      exec 1>&3 2>&4 3>&- 4>&-
      wait "$TEE_PID" 2>/dev/null || true
      TEE_PID=""
    fi
    if [[ -n "${{LOG_PIPE_DIR:-}}" ]]; then
      rm -rf "$LOG_PIPE_DIR" 2>/dev/null || true
      LOG_PIPE_DIR=""
    fi
    return "$rc"
  }}
  on_err() {{
    local rc=$?
    local line_no="$1"
    printf '%s 步骤 [%s] 在第 %s 行失败 (exit=%s)\n' "$(c_red '[BASTION][ERROR]')" "${{CURRENT_STEP:-unknown}}" "$line_no" "$rc" >&2
    if [[ -n "${{LOG_FILE:-}}" ]]; then
      printf '完整日志: %s\n' "$LOG_FILE" >&2
    fi
    exit "$rc"
  }}
  trap 'on_err $LINENO' ERR
  trap 'cleanup_and_exit' EXIT"#
    )
    .ok();

    if o.enable_log_file {
        writeln!(
            out,
            r#"
  LOG_FILE="/var/log/server-bootstrap-$(date +%Y%m%d-%H%M%S).log"
  LOG_PIPE_DIR="$(mktemp -d)"
  mkfifo "$LOG_PIPE_DIR/out.fifo"
  exec 3>&1 4>&2
  tee -a "$LOG_FILE" < "$LOG_PIPE_DIR/out.fifo" >&3 &
  TEE_PID=$!
  exec > "$LOG_PIPE_DIR/out.fifo" 2>&1"#
        )
        .ok();
    }

    writeln!(
        out,
        r#"
  step() {{
    CURRENT_STEP="$1"
    printf '\n%s %s\n' "$(c_amber '==> [BASTION]')" "$1"
  }}
  ok()   {{ printf '  %s %s\n' "$(c_green '✓')" "$1"; }}
  warn() {{ printf '  %s %s\n' "$(c_amber '!')" "$1"; }}

  export DEBIAN_FRONTEND=noninteractive
  export APT_LISTCHANGES_FRONTEND=none
  export NEEDRESTART_MODE=l
  export NEEDRESTART_SUSPEND=1

  local OS_ID="unknown" OS_CODENAME="unknown" OS_VERSION="unknown"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${{ID:-unknown}}"
    OS_CODENAME="${{VERSION_CODENAME:-unknown}}"
    OS_VERSION="${{VERSION_ID:-unknown}}"
  fi
  local ARCH
  ARCH="$(uname -m)"
  if [[ "$OS_ID" != "debian" && "${{ID_LIKE:-}}" != *debian* ]]; then
    warn "检测到非 Debian 系统 (ID=${{OS_ID}})，将继续尝试兼容执行"
  fi
  printf '%s Debian %s (%s) | Arch: %s | Host: %s\n' "$(c_amber 'BASTION Provisioning')" "$OS_VERSION" "$OS_CODENAME" "$ARCH" "$(hostname 2>/dev/null || echo unknown)"

  local APT_UPDATED=0
  apt_get() {{
    apt-get -o DPkg::Lock::Timeout=300 "$@"
  }}
  ensure_apt_updated() {{
    if [[ "$APT_UPDATED" -eq 0 ]]; then
      apt_get update -qq
      APT_UPDATED=1
    fi
  }}
  is_pkg_installed() {{
    dpkg-query -W -f='${{Status}}\n' "$1" 2>/dev/null | grep -qx 'install ok installed'
  }}
  apt_install_missing() {{
    local missing=()
    local pkg
    for pkg in "$@"; do
      if ! is_pkg_installed "$pkg"; then
        missing+=("$pkg")
      fi
    done
    if [[ "${{#missing[@]}}" -eq 0 ]]; then
      ok "所需 ${{#}} 个 APT 软件包均已安装，跳过重复安装"
      return 0
    fi
    ensure_apt_updated
    apt_get install -y "${{missing[@]}}"
  }}
  append_line_once() {{
    local file="$1"
    local line="$2"
    mkdir -p "$(dirname "$file")"
    touch "$file"
    if ! grep -Fqx "$line" "$file" 2>/dev/null; then
      printf '%s\n' "$line" >> "$file"
    fi
  }}
  ensure_root_path() {{
    local dir="$1"
    case ":$PATH:" in
      *":$dir:"*) ;;
      *) export PATH="$dir:$PATH" ;;
    esac
    append_line_once /root/.bashrc "export PATH=\"$dir:\$PATH\""
    if [[ -f /root/.zshrc ]]; then
      append_line_once /root/.zshrc "export PATH=\"$dir:\$PATH\""
    fi
  }}

  local CURRENT_SSH_PORT=""
  if [[ -n "${{SSH_CONNECTION:-}}" ]]; then
    CURRENT_SSH_PORT="$(awk '{{print $4}}' <<< "$SSH_CONNECTION")"
  fi
  if [[ -z "$CURRENT_SSH_PORT" ]] && command -v sshd >/dev/null 2>&1; then
    CURRENT_SSH_PORT="$(sshd -T 2>/dev/null | awk '/^port /{{print $2; exit}}')" || true
  fi
  CURRENT_SSH_PORT="${{CURRENT_SSH_PORT:-22}}"
  ok "当前活跃 SSH 端口识别为: ${{CURRENT_SSH_PORT}}""#
    )
    .ok();

    if effective.is_empty() {
        writeln!(
            out,
            "\n  warn \"未选择任何模块，脚本未执行系统变更。\"\n}}\n\nmain \"$@\""
        )
        .ok();
        let sha256 = sha256_hex(&out);
        let (preflight_checks, touched_files) =
            build_preflight(&config, effective, &parsed_ssh_keys, target_debian_preview);
        return Ok(RenderOutput {
            config,
            resolved,
            parsed_ssh_keys,
            script: out,
            sha256,
            preflight_checks,
            touched_files,
        });
    }

    // =========================================================================
    // Phase 1: System update, Swap, Hostname, Sysctl, Fail2ban
    // =========================================================================
    let has_p1 = [
        "sys_update",
        "swap_setup",
        "hostname_setup",
        "sysctl_hardening",
        "fail2ban",
    ]
    .iter()
    .any(|id| effective.contains(*id));

    if has_p1 {
        writeln!(out, "\n  # === Phase 1: 系统基础、内核与防爆破 ===").ok();

        if effective.contains("sys_update") {
            writeln!(
                out,
                r#"  step "Phase 1 / 系统全量更新与自动安全补丁"
  if command -v debconf-set-selections >/dev/null 2>&1; then
    echo "unattended-upgrades unattended-upgrades/enable_auto_updates boolean true" | debconf-set-selections
  fi
  mkdir -p /etc/needrestart/conf.d
  cat > /etc/needrestart/conf.d/99-no-ssh-restart.conf << 'EOF'
$nrconf{{override_rc}}{{qr(^ssh(\.service)?$)}} = 0;
EOF
  ensure_apt_updated
  apt_get -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" full-upgrade -y
  apt_install_missing unattended-upgrades apt-listchanges needrestart
  cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  dpkg-reconfigure -f noninteractive unattended-upgrades || true"#
            )
            .ok();
            if !o.timezone.is_empty() {
                writeln!(
                    out,
                    "  if command -v timedatectl >/dev/null 2>&1; then\n    if [[ \"$(timedatectl show -p Timezone --value 2>/dev/null || true)\" != {} ]]; then\n      timedatectl set-timezone {} || true\n    fi\n  fi",
                    sh_single_quote(&o.timezone),
                    sh_single_quote(&o.timezone)
                )
                .ok();
            }
            writeln!(out, "  ok \"系统更新与自动安全补丁已配置\"").ok();
        }

        if effective.contains("swap_setup") {
            let gb = o.swap_size_gb;
            let mb = u32::from(gb) * 1024;
            writeln!(
                out,
                r#"  step "Phase 1 / Swap 自动创建 ({gb}G)"
  if [[ -z "$(swapon --show)" ]]; then
    if [[ ! -s /swapfile ]]; then
      fallocate -l {gb}G /swapfile 2>/dev/null || {{ rm -f /swapfile; dd if=/dev/zero of=/swapfile bs=1M count={mb} status=none; }}
    fi
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    append_line_once /etc/fstab "/swapfile none swap sw 0 0"
    printf 'vm.swappiness = 10\n' > /etc/sysctl.d/98-swap.conf
    sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
    ok "已创建并启用 {gb}G /swapfile"
  else
    ok "检测到现有 Swap，跳过创建"
  fi"#
            )
            .ok();
        }

        if effective.contains("hostname_setup") && !o.hostname.is_empty() {
            let host_q = sh_single_quote(&o.hostname);
            let host_raw = &o.hostname;
            writeln!(
                out,
                r#"  step "Phase 1 / Hostname 配置 ({host_raw})"
  if command -v hostnamectl >/dev/null 2>&1; then
    hostnamectl set-hostname {host_q}
  else
    printf '%s\n' {host_q} > /etc/hostname
    hostname {host_q}
  fi
  if grep -qE '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
    sed -i "s/^127\.0\.1\.1.*/127.0.1.1 {host_raw}/" /etc/hosts
  else
    printf '127.0.1.1 %s\n' {host_q} >> /etc/hosts
  fi
  ok "Hostname 已设置为 {host_raw}""#
            )
            .ok();
        }

        if effective.contains("sysctl_hardening") {
            writeln!(
                out,
                r#"  step "Phase 1 / 内核网络与进程加固 (sysctl)"
  cat > /etc/sysctl.d/99-hardening.conf << 'EOF'
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
EOF"#
            )
            .ok();
            if o.enable_bbr {
                writeln!(
                    out,
                    r#"  modprobe tcp_bbr 2>/dev/null || true
  if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    cat >> /etc/sysctl.d/99-hardening.conf << 'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
    ok "内核支持 BBR，已写入 fq + bbr"
  else
    warn "当前内核不支持 tcp_bbr，已跳过 BBR 配置"
  fi"#
                )
                .ok();
            }
            writeln!(
                out,
                r#"  while IFS= read -r sysctl_line; do
    [[ -z "$sysctl_line" || "$sysctl_line" == \#* ]] && continue
    local kv="${{sysctl_line// /}}"
    sysctl -w "$kv" >/dev/null 2>&1 || warn "跳过只读或不支持的内核参数: $kv"
  done < /etc/sysctl.d/99-hardening.conf
  if [[ -f /etc/ufw/sysctl.conf ]]; then
    if [[ ! -f /etc/ufw/sysctl.conf.pre-bastion.bak ]]; then
      cp -a /etc/ufw/sysctl.conf /etc/ufw/sysctl.conf.pre-bastion.bak
    fi
    sed -i \
      -e 's|^#\?net/ipv4/conf/all/accept_redirects=.*|net/ipv4/conf/all/accept_redirects=0|' \
      -e 's|^#\?net/ipv4/conf/default/accept_redirects=.*|net/ipv4/conf/default/accept_redirects=0|' \
      -e 's|^#\?net/ipv6/conf/all/accept_redirects=.*|net/ipv6/conf/all/accept_redirects=0|' \
      /etc/ufw/sysctl.conf || true
  fi
  ok "sysctl 加固已生效""#
            )
            .ok();
        }

        if effective.contains("fail2ban") {
            let port_expr = if effective.contains("ssh_hardening") {
                if o.ufw_keep_current_ssh_port {
                    format!(
                        r#"$(if [[ "$CURRENT_SSH_PORT" != "{p}" ]]; then echo "{p},${{CURRENT_SSH_PORT}}"; else echo "{p}"; fi)"#,
                        p = o.ssh_port
                    )
                } else {
                    o.ssh_port.to_string()
                }
            } else {
                "${CURRENT_SSH_PORT}".to_string()
            };

            writeln!(
                out,
                r#"  step "Phase 1 / Fail2ban 防暴力破解"
  apt_install_missing fail2ban python3-systemd nftables
  local F2B_BANACTION="nftables-multiport"
  local F2B_ALLPORTS="nftables-allports"
  if ! command -v nft >/dev/null 2>&1; then
    F2B_BANACTION="iptables-multiport"
    F2B_ALLPORTS="iptables-allports"
  fi
  local F2B_PORT="{port_expr}"
  local F2B_CONF="/etc/fail2ban/jail.d/zz-sshd-hardening.local"
  local F2B_TMP
  F2B_TMP="$(mktemp)"
  cat > "$F2B_TMP" << EOF
[sshd]
enabled = true
port = ${{F2B_PORT}}
backend = systemd
banaction = ${{F2B_BANACTION}}
banaction_allports = ${{F2B_ALLPORTS}}
maxretry = {maxretry}
findtime = {findtime}
bantime = {bantime}
EOF
  local F2B_CHANGED=0
  if [[ ! -f "$F2B_CONF" ]] || ! cmp -s "$F2B_TMP" "$F2B_CONF"; then
    install -m 0644 "$F2B_TMP" "$F2B_CONF"
    F2B_CHANGED=1
  fi
  rm -f "$F2B_TMP"
  if ! fail2ban-client -t >/dev/null 2>&1; then
    echo "[BASTION][FATAL] Fail2ban 配置校验失败 (fail2ban-client -t):" >&2
    fail2ban-client -t >&2 || true
    exit 1
  fi
  systemctl enable fail2ban >/dev/null 2>&1 || systemctl enable fail2ban
  if ! systemctl is-active --quiet fail2ban; then
    systemctl start fail2ban
  elif [[ "$F2B_CHANGED" -eq 1 ]] || ! fail2ban-client status sshd >/dev/null 2>&1; then
    systemctl restart fail2ban
  else
    ok "检测到 Fail2ban 已运行且 sshd 配置无变更，无需重启"
  fi
  local f2b_ready=0
  local f2b_attempt
  local f2b_state=""
  for f2b_attempt in $(seq 1 30); do
    if fail2ban-client status sshd >/dev/null 2>&1; then
      f2b_ready=1
      break
    fi
    f2b_state="$(systemctl is-active fail2ban 2>/dev/null || true)"
    if [[ "$f2b_attempt" -ge 3 && ( "$f2b_state" == "failed" || "$f2b_state" == "inactive" ) ]]; then
      break
    fi
    sleep 0.5
  done
  if [[ "$f2b_ready" -ne 1 ]]; then
    echo "[BASTION][FATAL] Fail2ban 未能在预期时间内就绪或 sshd jail 未激活:" >&2
    systemctl status fail2ban --no-pager >&2 || true
    journalctl -u fail2ban -n 25 --no-pager >&2 || true
    exit 1
  fi
  ok "Fail2ban sshd 防护运行正常 (port=${{F2B_PORT}}, action=${{F2B_BANACTION}})""#,
                maxretry = o.fail2ban_maxretry,
                findtime = o.fail2ban_findtime,
                bantime = o.fail2ban_bantime
            )
            .ok();
        }
    }

    // =========================================================================
    // Phase 2: Merged Core APT Tools
    // =========================================================================
    let needs_base_deps = [
        "oh_my_zsh",
        "docker",
        "nvm_node",
        "conda_env",
        "cli_herdr",
        "cli_pi",
        "cli_claude",
        "cli_codex",
        "cli_grok",
        "cli_agy",
    ]
    .iter()
    .any(|id| effective.contains(*id));

    let pkg_map: &[(&str, &str)] = &[
        ("pkg_wget", "wget"),
        ("pkg_curl", "curl"),
        ("pkg_vim", "vim"),
        ("pkg_htop", "htop"),
        ("pkg_iperf3", "iperf3"),
        ("pkg_git", "git"),
        ("pkg_zsh", "zsh"),
        ("pkg_tmux", "tmux"),
        ("pkg_jq", "jq"),
        ("pkg_ripgrep", "ripgrep"),
        ("pkg_build_essential", "build-essential"),
    ];

    let mut apt_pkgs: Vec<&str> = Vec::new();
    if needs_base_deps {
        apt_pkgs.extend_from_slice(&[
            "ca-certificates",
            "gnupg",
            "lsb-release",
            "tar",
            "gzip",
            "xz-utils",
            "unzip",
        ]);
    }
    for (mod_id, pkg) in pkg_map {
        if effective.contains(*mod_id) && !apt_pkgs.contains(pkg) {
            apt_pkgs.push(pkg);
        }
    }
    let has_btop = effective.contains("pkg_btop");

    if !apt_pkgs.is_empty() || has_btop {
        writeln!(out, "\n  # === Phase 2: 常用命令行工具 ===").ok();
        writeln!(out, r#"  step "Phase 2 / 合并安装 APT 常用工具""#).ok();
        if !apt_pkgs.is_empty() {
            writeln!(out, "  apt_install_missing {}", apt_pkgs.join(" ")).ok();
        }
        if has_btop {
            writeln!(
                out,
                r#"  if is_pkg_installed btop; then
    ok "检测到 btop 已安装，跳过重复安装"
  else
    ensure_apt_updated
    if apt-cache show btop >/dev/null 2>&1; then
      apt_get install -y btop
    else
      warn "当前 Debian 仓库不包含 btop (常见于 Debian 11)，已跳过"
    fi
  fi"#
            )
            .ok();
        }
        writeln!(out, "  ok \"APT 常用工具已就绪\"").ok();
    }

    // =========================================================================
    // Phase 3: Zsh & Oh My Zsh
    // =========================================================================
    if effective.contains("oh_my_zsh") {
        writeln!(out, "\n  # === Phase 3: Shell 环境 (Zsh + Oh My Zsh) ===").ok();
        writeln!(out, r#"  step "Phase 3 / 安装与配置 Oh My Zsh""#).ok();
        writeln!(
            out,
            r#"  if [[ ! -d /root/.oh-my-zsh ]]; then
    if [[ -f /root/.zshrc ]] && ! grep -q 'oh-my-zsh.sh' /root/.zshrc 2>/dev/null; then
      if [[ ! -f /root/.zshrc.pre-bootstrap.bak ]]; then
        mv /root/.zshrc /root/.zshrc.pre-bootstrap.bak
      else
        mv /root/.zshrc "/root/.zshrc.pre-bootstrap.$(date +%s).bak"
      fi
    fi
    local tmp_omz
    tmp_omz="$(mktemp)"
    curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL \
      "https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh" -o "$tmp_omz"
    RUNZSH=no CHSH=no sh "$tmp_omz" --unattended </dev/null
    rm -f "$tmp_omz"
    ok "Oh My Zsh 安装完成"
  else
    ok "检测到 /root/.oh-my-zsh 已存在，跳过重装"
  fi"#
        )
        .ok();

        if !o.zsh_plugins.is_empty() {
            writeln!(
                out,
                r#"  local ZSH_CUSTOM_DIR="${{ZSH_CUSTOM:-/root/.oh-my-zsh/custom}}""#
            )
            .ok();
            for plugin in &o.zsh_plugins {
                let repo = match plugin.as_str() {
                    "zsh-autosuggestions" => "https://github.com/zsh-users/zsh-autosuggestions",
                    "zsh-syntax-highlighting" => {
                        "https://github.com/zsh-users/zsh-syntax-highlighting"
                    }
                    _ => continue,
                };
                writeln!(
                    out,
                    r#"  if [[ ! -d "$ZSH_CUSTOM_DIR/plugins/{plugin}" ]]; then
    git clone --depth=1 "{repo}" "$ZSH_CUSTOM_DIR/plugins/{plugin}" </dev/null
  else
    ok "检测到 Zsh 插件 {plugin} 已存在，跳过克隆"
  fi"#
                )
                .ok();
            }
            // Note: validation already guarantees zsh-syntax-highlighting is placed last.
            let mut plugin_list = vec!["git".to_string()];
            plugin_list.extend(o.zsh_plugins.iter().cloned());
            let joined = plugin_list.join(" ");
            writeln!(
                out,
                r#"  if [[ -f /root/.zshrc ]]; then
    if grep -qE '^plugins=\([^)]*\)$' /root/.zshrc; then
      sed -i "s/^plugins=(.*)/plugins=({joined})/" /root/.zshrc
    elif grep -qE '^plugins=\(' /root/.zshrc; then
      warn "检测到 /root/.zshrc 使用多行 plugins=(...) 配置，已保留原配置"
    else
      append_line_once /root/.zshrc "plugins=({joined})"
    fi
  fi"#
            )
            .ok();
        }

        if o.set_default_shell_zsh {
            writeln!(
                out,
                r#"  if command -v zsh >/dev/null 2>&1; then
    local ZSH_BIN
    ZSH_BIN="$(command -v zsh)"
    if [[ "$(getent passwd root | cut -d: -f7)" == "$ZSH_BIN" ]]; then
      ok "root 默认 Shell 已是 ${{ZSH_BIN}}，跳过切换"
    else
      usermod -s "$ZSH_BIN" root
      ok "已将 root 默认 Shell 切换为 ${{ZSH_BIN}}"
    fi
  fi"#
            )
            .ok();
        }
    }

    // =========================================================================
    // Phase 4: Containers & Runtimes
    // =========================================================================
    let has_p4 = ["docker", "nvm_node", "python_sys", "conda_env"]
        .iter()
        .any(|id| effective.contains(*id));

    if has_p4 {
        writeln!(out, "\n  # === Phase 4: 容器与开发运行环境 ===").ok();

        if effective.contains("docker") {
            writeln!(out, r#"  step "Phase 4 / 安装 Docker Engine 与 Compose""#).ok();
            if o.docker_log_rotation {
                writeln!(
                    out,
                    r#"  if [[ ! -f /etc/docker/daemon.json ]]; then
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json << 'EOF'
{{
  "log-driver": "json-file",
  "log-opts": {{
    "max-size": "50m",
    "max-file": "3"
  }}
}}
EOF
  else
    ok "检测到 /etc/docker/daemon.json 已存在，保留原配置"
  fi"#
                )
                .ok();
            }
            writeln!(
                out,
                r#"  local DOCKER_PREINSTALLED=0
  if ! command -v docker >/dev/null 2>&1; then
    local tmp_docker
    tmp_docker="$(mktemp)"
    curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL "https://get.docker.com" -o "$tmp_docker"
    sh "$tmp_docker" </dev/null
    rm -f "$tmp_docker"
  else
    DOCKER_PREINSTALLED=1
    ok "检测到 Docker 已安装 ($(docker --version 2>/dev/null || echo installed))，跳过重复安装"
  fi
  systemctl enable --now docker
  if docker compose version >/dev/null 2>&1; then
    ok "Docker 与 Docker Compose 就绪 ($(docker --version))"
  elif [[ "$DOCKER_PREINSTALLED" -eq 1 ]]; then
    ensure_apt_updated
    if apt-cache show docker-compose-plugin >/dev/null 2>&1; then
      apt_get install -y docker-compose-plugin
    fi
    if docker compose version >/dev/null 2>&1; then
      ok "已为现有 Docker 补装 Compose v2 插件 ($(docker --version))"
    else
      warn "检测到预装 Docker 缺少 docker compose v2 插件，请按需手动安装 docker-compose-plugin"
    fi
  else
    docker compose version >/dev/null
    ok "Docker 与 Docker Compose 就绪 ($(docker --version))"
  fi"#
            )
            .ok();
        }

        if effective.contains("nvm_node") {
            let node_q = sh_single_quote(&o.node_version);
            writeln!(
                out,
                r#"  step "Phase 4 / 安装 NVM 与 Node.js ({})"
  if [[ ! -s /root/.nvm/nvm.sh ]]; then
    local tmp_nvm
    tmp_nvm="$(mktemp)"
    curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL \
      "https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh" -o "$tmp_nvm"
    PROFILE=/dev/null bash "$tmp_nvm" </dev/null
    rm -f "$tmp_nvm"
  else
    ok "检测到 NVM 已安装 (/root/.nvm)，跳过重装"
  fi
  for rc in /root/.bashrc /root/.zshrc; do
    if [[ "$rc" == "/root/.bashrc" || -f "$rc" ]]; then
      append_line_once "$rc" 'export NVM_DIR="$HOME/.nvm"'
      append_line_once "$rc" '[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"'
    fi
  done
  trap - ERR
  set +euo pipefail
  export NVM_DIR="/root/.nvm"
  # shellcheck disable=SC1091
  . "$NVM_DIR/nvm.sh"
  local INSTALLED_NODE=""
  INSTALLED_NODE="$(nvm version {node_q} 2>/dev/null)" || true
  local NVM_RC=0
  if [[ "$INSTALLED_NODE" == v* ]]; then
    nvm use {node_q} >/dev/null || NVM_RC=$?
    if [[ "$NVM_RC" -eq 0 ]]; then
      ok "检测到 Node.js (${{INSTALLED_NODE}}) 已通过 NVM 安装，跳过重复下载"
    fi
  else
    nvm install {node_q} || NVM_RC=$?
  fi
  if [[ "$NVM_RC" -eq 0 ]]; then
    nvm alias default {node_q} >/dev/null || NVM_RC=$?
  fi"#,
                o.node_version
            )
            .ok();
            if o.enable_corepack {
                writeln!(
                    out,
                    r#"  if [[ "$NVM_RC" -eq 0 ]]; then
    if ! command -v corepack >/dev/null 2>&1; then
      npm install -g corepack || warn "corepack 安装失败，请手动检查"
    fi
    if command -v corepack >/dev/null 2>&1; then
      corepack enable || warn "corepack enable 失败，请手动检查"
    fi
  fi"#
                )
                .ok();
            }
            writeln!(
                out,
                r#"  local NODE_VER=""
  if [[ "$NVM_RC" -eq 0 ]]; then
    NODE_VER="$(node -v 2>/dev/null)" || true
    NODE_VER="${{NODE_VER:-installed}}"
  fi
  set -euo pipefail
  trap 'on_err $LINENO' ERR
  if [[ "$NVM_RC" -ne 0 ]]; then
    echo "[BASTION][FATAL] NVM 安装或切换 Node.js ({}) 失败 (exit=${{NVM_RC}})" >&2
    exit "$NVM_RC"
  fi
  ok "NVM 与 Node.js 就绪 (${{NODE_VER}})""#,
                o.node_version
            )
            .ok();
        }

        if effective.contains("python_sys") {
            writeln!(
                out,
                r#"  step "Phase 4 / 安装 Python 3 系统环境"
  apt_install_missing python3 python3-pip python3-venv python3-dev pipx"#
            )
            .ok();
            if o.install_uv {
                writeln!(
                    out,
                    r#"  ensure_root_path "/root/.local/bin"
  if ! command -v uv >/dev/null 2>&1; then
    local tmp_uv
    tmp_uv="$(mktemp)"
    curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL "https://astral.sh/uv/install.sh" -o "$tmp_uv"
    sh "$tmp_uv" </dev/null
    rm -f "$tmp_uv"
  else
    ok "检测到 uv 已安装 ($(command -v uv))，跳过重复安装"
  fi"#
                )
                .ok();
            }
            writeln!(
                out,
                r#"  ok "Python 3 就绪 ($(python3 --version 2>&1))，Debian 12/13 请优先使用 venv / uv / pipx""#
            )
            .ok();
        }

        if effective.contains("conda_env") {
            let is_miniforge = o.conda_distro == "miniforge";
            let label = if is_miniforge {
                "Miniforge3"
            } else {
                "Miniconda3"
            };
            let prefix = if is_miniforge {
                "/root/miniforge3"
            } else {
                "/root/miniconda3"
            };
            let url_expr = if is_miniforge {
                "https://github.com/conda-forge/miniforge/releases/latest/download/Miniforge3-Linux-${ARCH}.sh"
            } else {
                "https://repo.anaconda.com/miniconda/Miniconda3-latest-Linux-${ARCH}.sh"
            };
            writeln!(
                out,
                r#"  step "Phase 4 / 安装 {label} (${{ARCH}})"
  if [[ ! -x "{prefix}/bin/conda" ]]; then
    local tmp_conda="/var/tmp/bastion-conda-installer.sh"
    curl --connect-timeout 15 --max-time 300 --retry 3 --retry-delay 2 -fsSL "{url_expr}" -o "$tmp_conda"
    CONDA_PLUGINS_AUTO_ACCEPT_TOS=yes bash "$tmp_conda" -b -u -p "{prefix}" </dev/null
    rm -f "$tmp_conda"
    ok "{label} 安装完成 ({prefix})"
  else
    ok "检测到 {label} 已安装 ({prefix})，跳过重复下载"
  fi
  set +u
  if ! grep -q '>>> conda initialize >>>' /root/.bashrc 2>/dev/null; then
    "{prefix}/bin/conda" init bash >/dev/null 2>&1 || true
  fi
  if command -v zsh >/dev/null 2>&1 && [[ -f /root/.zshrc ]] && ! grep -q '>>> conda initialize >>>' /root/.zshrc 2>/dev/null; then
    "{prefix}/bin/conda" init zsh >/dev/null 2>&1 || true
  fi"#
            )
            .ok();
            if !o.conda_auto_activate_base {
                writeln!(
                    out,
                    r#"  "{prefix}/bin/conda" config --set auto_activate_base false || true"#
                )
                .ok();
            }
            writeln!(
                out,
                r#"  set -u
  ok "{label} 环境就绪 ({prefix})""#
            )
            .ok();
        }
    }

    // =========================================================================
    // Phase 5: AI & Dev CLI Tools
    // =========================================================================
    let cli_defs: &[(&str, &str, &str, &str, &str)] = &[
        (
            "cli_herdr",
            "herdr",
            "herdr",
            "https://herdr.dev/install.sh",
            "sh",
        ),
        ("cli_pi", "pi", "pi", "https://pi.dev/install.sh", "sh"),
        (
            "cli_claude",
            "claude-code",
            "claude",
            "https://claude.ai/install.sh",
            "bash",
        ),
        (
            "cli_codex",
            "codex-cli",
            "codex",
            "https://chatgpt.com/codex/install.sh",
            "sh",
        ),
        (
            "cli_grok",
            "grok-cli",
            "grok",
            "https://x.ai/cli/install.sh",
            "bash",
        ),
        (
            "cli_agy",
            "agy-cli",
            "agy",
            "https://antigravity.google/cli/install.sh",
            "bash",
        ),
    ];

    let selected_clis: Vec<&(&str, &str, &str, &str, &str)> = cli_defs
        .iter()
        .filter(|(id, _, _, _, _)| effective.contains(*id))
        .collect();

    if !selected_clis.is_empty() {
        writeln!(out, "\n  # === Phase 5: AI 与开发 CLI 工具 ===").ok();
        writeln!(out, r#"  step "Phase 5 / 安装 AI 与开发 CLI 工具""#).ok();
        writeln!(
            out,
            r#"  ensure_root_path "/root/.local/bin"
  for extra_bin in /root/.grok/bin /root/.antigravity/antigravity/bin /root/.bun/bin /root/.cargo/bin; do
    if [[ -d "$extra_bin" ]]; then
      ensure_root_path "$extra_bin"
    fi
  done
  run_cli_non_interactive() {{
    local shell_bin="$1"
    local script_path="$2"
    if command -v setsid >/dev/null 2>&1; then
      CI=true CODEX_NON_INTERACTIVE=1 setsid -w "$shell_bin" "$script_path" </dev/null
    else
      CI=true CODEX_NON_INTERACTIVE=1 "$shell_bin" "$script_path" </dev/null
    fi
  }}"#
        )
        .ok();
        for (_, name, bin_name, url, shell_bin) in selected_clis {
            if o.continue_on_cli_error {
                writeln!(
                    out,
                    r#"  if command -v {bin_name} >/dev/null 2>&1; then
    ok "检测到 {name} 已安装 ($(command -v {bin_name}))，跳过重复安装"
  elif (
    tmp_cli="$(mktemp)"
    trap 'rm -f "$tmp_cli"' EXIT
    curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL {url_q} -o "$tmp_cli" \
      && [[ -s "$tmp_cli" ]] \
      && run_cli_non_interactive {shell_bin} "$tmp_cli"
  ); then
    for extra_bin in /root/.local/bin /root/.grok/bin /root/.antigravity/antigravity/bin; do
      if [[ -d "$extra_bin" ]]; then
        ensure_root_path "$extra_bin"
      fi
    done
    if command -v {bin_name} >/dev/null 2>&1; then
      ok "{name} 安装完成 ($(command -v {bin_name}))"
    else
      warn "{name} 安装脚本已退出但未检测到可执行文件 {bin_name}，已记为失败"
      FAILED_CLIS+=("{name}")
    fi
  else
    warn "{name} 安装失败，已记录并继续执行后续阶段"
    FAILED_CLIS+=("{name}")
  fi"#,
                    url_q = sh_single_quote(url)
                )
                .ok();
            } else {
                writeln!(
                    out,
                    r#"  if command -v {bin_name} >/dev/null 2>&1; then
    ok "检测到 {name} 已安装 ($(command -v {bin_name}))，跳过重复安装"
  else
    (
      tmp_cli="$(mktemp)"
      trap 'rm -f "$tmp_cli"' EXIT
      curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL {url_q} -o "$tmp_cli" \
        && [[ -s "$tmp_cli" ]] \
        && run_cli_non_interactive {shell_bin} "$tmp_cli"
    )
    for extra_bin in /root/.local/bin /root/.grok/bin /root/.antigravity/antigravity/bin; do
      if [[ -d "$extra_bin" ]]; then
        ensure_root_path "$extra_bin"
      fi
    done
    if ! command -v {bin_name} >/dev/null 2>&1; then
      echo "[BASTION][FATAL] {name} 安装脚本已退出但未检测到可执行文件 {bin_name}" >&2
      exit 1
    fi
    ok "{name} 安装完成 ($(command -v {bin_name}))"
  fi"#,
                    url_q = sh_single_quote(url)
                )
                .ok();
            }
        }
    }

    // =========================================================================
    // Phase 6: UFW Firewall, SSH Root Key-Only Hardening, Non-root Lockout
    // =========================================================================
    let has_p6 = ["ufw_firewall", "ssh_hardening", "disable_non_root_accounts"]
        .iter()
        .any(|id| effective.contains(*id));

    if has_p6 {
        writeln!(out, "\n  # === Phase 6: 网络收口、SSH 专属加固与终态校验 ===").ok();

        if effective.contains("ufw_firewall") {
            let target_port_expr = if effective.contains("ssh_hardening") {
                o.ssh_port.to_string()
            } else {
                "${CURRENT_SSH_PORT}".to_string()
            };
            writeln!(
                out,
                r#"  step "Phase 6 / 配置 UFW 防火墙"
  apt_install_missing ufw
  ufw allow "{target_port_expr}/tcp" comment 'SSH'"#
            )
            .ok();
            if effective.contains("ssh_hardening") && o.ufw_keep_current_ssh_port {
                writeln!(
                    out,
                    r#"  if [[ "$CURRENT_SSH_PORT" != "{p}" ]]; then
    ufw allow "${{CURRENT_SSH_PORT}}/tcp" comment 'SSH-transition'
    warn "过渡期保留原 SSH 端口 ${{CURRENT_SSH_PORT}}/tcp，确认新端口 {p} 可连后再执行: ufw delete allow ${{CURRENT_SSH_PORT}}/tcp"
  fi"#,
                    p = o.ssh_port
                )
                .ok();
            }
            for port_spec in &o.ufw_extra_ports {
                writeln!(out, "  ufw allow {}", sh_single_quote(port_spec)).ok();
            }
            let has_docker_ufw = effective.contains("docker") && o.docker_ufw_hardening;
            if has_docker_ufw {
                writeln!(
                    out,
                    r#"  local UFW_AFTER_CHANGED=0
  local DEFAULT_IFACE=""
  DEFAULT_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {{print $5; exit}}')" || true
  if [[ -n "$DEFAULT_IFACE" ]] && ! grep -q '# BEGIN BASTION DOCKER-USER' /etc/ufw/after.rules 2>/dev/null; then
    cat >> /etc/ufw/after.rules << EOF
# BEGIN BASTION DOCKER-USER
*filter
:ufw-user-forward - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -i ${{DEFAULT_IFACE}} -j ufw-user-forward
-A DOCKER-USER -i ${{DEFAULT_IFACE}} -j DROP
-A DOCKER-USER -j RETURN
COMMIT
# END BASTION DOCKER-USER
EOF
    UFW_AFTER_CHANGED=1
    ok "已为默认出口网卡 ${{DEFAULT_IFACE}} 追加 DOCKER-USER 防绕过规则"
  elif grep -q '# BEGIN BASTION DOCKER-USER' /etc/ufw/after.rules 2>/dev/null; then
    ok "检测到 DOCKER-USER 防绕过规则已存在，跳过重复追加"
  fi"#
                )
                .ok();
            }
            writeln!(
                out,
                r#"  ufw default deny incoming
  ufw default allow outgoing
  ufw --force enable"#
            )
            .ok();
            if has_docker_ufw {
                writeln!(
                    out,
                    r#"  if [[ "$UFW_AFTER_CHANGED" -eq 1 ]]; then
    ufw reload >/dev/null || true
  fi"#
                )
                .ok();
            }
            writeln!(out, r#"  ok "UFW 防火墙已启用""#).ok();
        }

        if effective.contains("ssh_hardening") {
            writeln!(
                out,
                r#"  step "Phase 6 / SSH 加固 (仅 root 密钥登录，禁止所有非 root 登录)"
  mkdir -p /root/.ssh /run/sshd /etc/ssh/sshd_config.d
  chmod 700 /root/.ssh
  chmod 755 /run/sshd
  touch /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys"#
            )
            .ok();

            if o.strip_cloud_init_root_restriction {
                writeln!(
                    out,
                    r#"  if grep -qE 'command=|exit 142' /root/.ssh/authorized_keys 2>/dev/null; then
    if [[ ! -f /root/.ssh/authorized_keys.pre-bastion.bak ]]; then
      cp -a /root/.ssh/authorized_keys /root/.ssh/authorized_keys.pre-bastion.bak
    fi
    sed -i '/command=\|exit 142/d' /root/.ssh/authorized_keys
    warn "已备份并清理云镜像预置的 root 阻断公钥行"
  fi"#
                )
                .ok();
            }

            for key in &parsed_ssh_keys {
                writeln!(
                    out,
                    "  append_line_once /root/.ssh/authorized_keys {}",
                    sh_single_quote(&key.normalized)
                )
                .ok();
            }

            writeln!(
                out,
                r#"  if ! grep -Ev '^[[:space:]]*(#|$)|command=|exit 142' /root/.ssh/authorized_keys \
       | grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+'; then
    echo "[BASTION][FATAL] /root/.ssh/authorized_keys 缺少有效的非受限 OpenSSH 公钥，已中止 SSH 加固以防止锁死服务器。" >&2
    exit 1
  fi

  if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
    if [[ ! -f /etc/ssh/sshd_config.pre-bastion.bak ]]; then
      cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.pre-bastion.bak
    fi
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  fi

  local KBD_DIRECTIVE="KbdInteractiveAuthentication no"
  local SSH_VER=""
  SSH_VER="$(sshd -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+' | head -n1 | sed 's/OpenSSH_//')" || true
  if [[ -n "$SSH_VER" ]]; then
    local SSH_MAJ="${{SSH_VER%%.*}}"
    local SSH_MIN="${{SSH_VER#*.}}"
    if (( SSH_MAJ < 8 || (SSH_MAJ == 8 && SSH_MIN < 7) )); then
      KBD_DIRECTIVE="ChallengeResponseAuthentication no"
    fi
  fi

  local SSH_CONF="/etc/ssh/sshd_config.d/00-hardening.conf"
  local SSH_CONF_BAK=""
  if [[ -f "$SSH_CONF" ]]; then
    SSH_CONF_BAK="$(mktemp)"
    cp -a "$SSH_CONF" "$SSH_CONF_BAK"
  fi
  rollback_ssh_conf() {{
    if [[ -n "$SSH_CONF_BAK" && -f "$SSH_CONF_BAK" ]]; then
      mv -f "$SSH_CONF_BAK" "$SSH_CONF"
    else
      rm -f "$SSH_CONF"
    fi
  }}
  cat > "$SSH_CONF" << EOF
Port {port}
AllowUsers root
PermitRootLogin prohibit-password
PasswordAuthentication no
${{KBD_DIRECTIVE}}
PubkeyAuthentication yes
AuthenticationMethods publickey
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no"#,
                port = o.ssh_port
            )
            .ok();

            if o.ssh_keepalive {
                writeln!(out, "ClientAliveInterval 60\nClientAliveCountMax 3").ok();
            }

            writeln!(
                out,
                r#"EOF
  if ! sshd -t; then
    rollback_ssh_conf
    echo "[BASTION][FATAL] sshd -t 语法校验失败，已自动回滚 $SSH_CONF" >&2
    exit 1
  fi

  local SSHD_EFF=""
  SSHD_EFF="$(sshd -T)"
  if ! grep -q '^allowusers root$' <<< "$SSHD_EFF" \
     || ! grep -q '^passwordauthentication no$' <<< "$SSHD_EFF" \
     || ! grep -qE '^permitrootlogin (prohibit-password|without-password)$' <<< "$SSHD_EFF" \
     || ! grep -q '^port {port}$' <<< "$SSHD_EFF"; then
    rollback_ssh_conf
    echo "[BASTION][FATAL] sshd -T 生效态断言未通过（可能被 /etc/ssh/sshd_config 顶部指令遮蔽），已自动回滚" >&2
    grep -E '^(port|allowusers|permitrootlogin|passwordauthentication) ' <<< "$SSHD_EFF" >&2 || true
    exit 1
  fi
  if [[ -n "$SSH_CONF_BAK" ]]; then
    rm -f "$SSH_CONF_BAK"
  fi
  if grep -q '^usepam no$' <<< "$SSHD_EFF" && passwd -S root 2>/dev/null | grep -qE '^root[[:space:]]+L'; then
    warn "检测到 UsePAM no 且 root shadow 处于锁定态，可能影响公钥登录，请立即测试新会话"
  fi

  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
    if command -v ss >/dev/null 2>&1 && ! ss -tln | grep -qE ':{port}[[:space:]]'; then
      mkdir -p /etc/systemd/system/ssh.socket.d
      cat > /etc/systemd/system/ssh.socket.d/override.conf << 'EOF'
[Socket]
ListenStream=
ListenStream={port}
EOF
      systemctl daemon-reload
      systemctl restart ssh.socket
    fi
  else
    systemctl reload ssh || systemctl reload sshd || systemctl restart ssh || systemctl restart sshd
  fi
  ok "SSH 加固已生效: Port {port}, AllowUsers root, 仅密钥登录""#,
                port = o.ssh_port
            )
            .ok();
        }

        if effective.contains("disable_non_root_accounts") {
            writeln!(
                out,
                r#"  step "Phase 6 / 锁定非 root 普通交互账户"
  if [[ -n "${{SUDO_USER:-}}" ]] && ! grep -Ev '^[[:space:]]*(#|$)|command=|exit 142' /root/.ssh/authorized_keys 2>/dev/null \
       | grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-)[[:space:]]+[A-Za-z0-9+/=]+'; then
    echo "[BASTION][FATAL] 检测到通过 sudo 执行且 root 无有效直连公钥，拒绝锁定普通账户以防锁死" >&2
    exit 1
  fi
  local locked_count=0
  while IFS=: read -r acct _ uid _ _ _ shell; do
    if (( uid >= 1000 && uid < 60000 )) && [[ "$shell" != */nologin && "$shell" != */false ]]; then
      passwd -l "$acct" >/dev/null 2>&1 || true
      usermod -s /usr/sbin/nologin "$acct"
      warn "已锁定普通账户: $acct (UID=$uid)"
      locked_count=$((locked_count + 1))
    fi
  done < /etc/passwd
  ok "普通账户排查完成，共锁定 ${{locked_count}} 个非 root 交互账户""#
            )
            .ok();
        }
    }

    // Final branded summary table
    writeln!(
        out,
        r#"
  # === 终态汇总验收 ===
  printf '\n%s\n' "$(c_amber '============================================================')"
  printf '%s\n' "$(c_green '  BASTION 服务器初始化完成')"
  printf '%s\n' "$(c_amber '============================================================')"
  printf '  系统版本   : Debian %s (%s) / %s\n' "$OS_VERSION" "$OS_CODENAME" "$ARCH"
  printf '  目标 SSH   : Port %s (当前会话端口: %s)\n' {ssh_port_display} "$CURRENT_SSH_PORT"
  if [[ -n "$LOG_FILE" ]]; then
    printf '  日志文件   : %s\n' "$LOG_FILE"
  fi
  if [[ "${{#FAILED_CLIS[@]}}" -gt 0 ]]; then
    printf '  %s 以下第三方 CLI 安装失败: %s\n' "$(c_amber '[注意]')" "${{FAILED_CLIS[*]}}"
  fi
  printf '  %s 请保持当前终端不断开，立即新开窗口确认 root 公钥登录正常！\n' "$(c_amber '[提醒]')"
}}

main "$@""#,
        ssh_port_display = if effective.contains("ssh_hardening") {
            o.ssh_port.to_string()
        } else {
            "\"$CURRENT_SSH_PORT\"".to_string()
        }
    )
    .ok();

    let sha256 = sha256_hex(&out);
    let (preflight_checks, touched_files) =
        build_preflight(&config, effective, &parsed_ssh_keys, target_debian_preview);

    Ok(RenderOutput {
        config,
        resolved,
        parsed_ssh_keys,
        script: out,
        sha256,
        preflight_checks,
        touched_files,
    })
}

pub fn build_preview_response(output: RenderOutput) -> PreviewResponse {
    let line_count = output.script.lines().count();
    let byte_size = output.script.len();
    PreviewResponse {
        script: output.script,
        sha256: output.sha256,
        line_count,
        byte_size,
        resolved_modules: output.resolved.ordered,
        auto_added_deps: output.resolved.auto_added_deps,
        preflight_checks: output.preflight_checks,
        touched_files: output.touched_files,
        parsed_ssh_keys: output.parsed_ssh_keys,
    }
}

fn build_preflight(
    config: &ScriptConfig,
    effective: &BTreeSet<String>,
    parsed_keys: &[ParsedSshKey],
    target_debian: Option<&str>,
) -> (Vec<PreflightCheck>, Vec<String>) {
    let o = &config.options;
    let deb = target_debian.unwrap_or("12");
    let mut checks = Vec::new();
    let mut files = Vec::new();

    if o.enable_log_file {
        files.push("/var/log/server-bootstrap-<timestamp>.log".to_string());
    }
    if effective.contains("sys_update") {
        files.push("/etc/apt/apt.conf.d/20auto-upgrades".to_string());
        files.push("/etc/needrestart/conf.d/99-no-ssh-restart.conf".to_string());
    }
    if effective.contains("swap_setup") {
        files.push("/swapfile".to_string());
        files.push("/etc/fstab".to_string());
        files.push("/etc/sysctl.d/98-swap.conf".to_string());
        checks.push(PreflightCheck {
            level: "ok".to_string(),
            title: format!("Swap {} GB 防 OOM 保护已启用", o.swap_size_gb),
            detail: "无 Swap 时自动创建，避免小内存云主机在系统更新或安装运行时 OOM。".to_string(),
        });
    }
    if effective.contains("hostname_setup") && !o.hostname.is_empty() {
        files.push("/etc/hostname".to_string());
        files.push("/etc/hosts".to_string());
    }
    if effective.contains("sysctl_hardening") {
        files.push("/etc/sysctl.d/99-hardening.conf".to_string());
    }
    if effective.contains("fail2ban") {
        files.push("/etc/fail2ban/jail.d/zz-sshd-hardening.local".to_string());
    }
    if effective.contains("oh_my_zsh") {
        files.push("/root/.oh-my-zsh".to_string());
        files.push("/root/.zshrc".to_string());
    }
    if effective.contains("pkg_btop") && deb == "11" {
        checks.push(PreflightCheck {
            level: "warn".to_string(),
            title: "Debian 11 官方仓库不含 btop".to_string(),
            detail: "脚本执行时会自动检查 apt-cache，不可用时打印告警并跳过，不会中断后续步骤。"
                .to_string(),
        });
    }
    if effective.contains("docker") {
        if o.docker_log_rotation {
            files.push("/etc/docker/daemon.json".to_string());
        }
        if effective.contains("ufw_firewall") && !o.docker_ufw_hardening {
            checks.push(PreflightCheck {
                level: "warn".to_string(),
                title: "Docker 发布端口默认绕过 UFW INPUT 链".to_string(),
                detail: "仅需本机反代的容器建议显式绑定 127.0.0.1:PORT:PORT，或在参数中开启 DOCKER-USER 规则。"
                    .to_string(),
            });
        }
    }
    if effective.contains("cli_claude") {
        checks.push(PreflightCheck {
            level: "warn".to_string(),
            title: "Claude Code 在 root 下的运行提示".to_string(),
            detail: "Claude Code 在 root 用户下不允许使用 --dangerously-skip-permissions，常规交互不受影响。"
                .to_string(),
        });
    }
    if effective.contains("ufw_firewall") {
        files.push("/etc/ufw/user.rules".to_string());
        if o.docker_ufw_hardening && effective.contains("docker") {
            files.push("/etc/ufw/after.rules".to_string());
        }
    }
    if effective.contains("ssh_hardening") {
        files.push("/etc/ssh/sshd_config.d/00-hardening.conf".to_string());
        files.push("/root/.ssh/authorized_keys".to_string());
        if !parsed_keys.is_empty() {
            checks.push(PreflightCheck {
                level: "ok".to_string(),
                title: format!(
                    "已校验 {} 条 OpenSSH 公钥 + AllowUsers root",
                    parsed_keys.len()
                ),
                detail: format!(
                    "目标端口 {}，执行前会强制检查非受限公钥，并通过 sshd -t 与 sshd -T 双重断言。",
                    o.ssh_port
                ),
            });
        } else {
            checks.push(PreflightCheck {
                level: "warn".to_string(),
                title: "未在网页填入公钥，将依赖服务器已有 authorized_keys".to_string(),
                detail: "脚本会自动核验 /root/.ssh/authorized_keys 存在有效非受限公钥，缺失时中止防锁死。"
                    .to_string(),
            });
        }
        if deb == "11" {
            checks.push(PreflightCheck {
                level: "ok".to_string(),
                title: "Debian 11 (OpenSSH 8.4) 自动兼容".to_string(),
                detail: "脚本在目标机上按 sshd -V 自动切换为 ChallengeResponseAuthentication no。"
                    .to_string(),
            });
        }
    }
    if effective.contains("disable_non_root_accounts") && !effective.contains("ssh_hardening") {
        checks.push(PreflightCheck {
            level: "warn".to_string(),
            title: "已勾选锁定非 root 账户但未勾选 SSH 加固".to_string(),
            detail: "脚本仍会在 sudo 环境下校验 root 直连公钥，防止锁定唯一登录途径。".to_string(),
        });
    }
    if checks.is_empty() {
        checks.push(PreflightCheck {
            level: "ok".to_string(),
            title: "配置体检通过".to_string(),
            detail: "依赖关系已自动补齐，可直接生成 5 分钟临时短链或保存为长久脚本。".to_string(),
        });
    }

    (checks, files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::PRESETS;

    #[test]
    fn renders_all_presets_with_valid_bash_syntax() {
        for preset in PRESETS {
            let mut cfg = ScriptConfig {
                modules: preset.modules.iter().map(|s| (*s).to_string()).collect(),
                ..Default::default()
            };
            cfg.options.hostname = "debian-test-01".to_string();
            cfg.options.ssh_port = 2222;
            cfg.options.ssh_public_keys = vec![
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@test".to_string(),
            ];

            let rendered = render_script(&cfg, true, Some("12")).expect("preset renders");
            assert!(rendered.script.starts_with("#!/usr/bin/env bash\n"));
            assert!(rendered.script.contains("main \"$@\""));
            assert!(rendered.script.contains("AllowUsers root"));
            assert!(rendered.script.contains("DPkg::Lock::Timeout=300"));
            assert!(rendered.script.contains("python3-systemd"));

            // Verify generated script passes real `bash -n` on host
            let tmp = std::env::temp_dir().join(format!("bastion-test-{}.sh", preset.id));
            std::fs::write(&tmp, &rendered.script).expect("write temp script");
            let status = std::process::Command::new("bash")
                .arg("-n")
                .arg(&tmp)
                .status()
                .expect("run bash -n");
            let _ = std::fs::remove_file(&tmp);
            assert!(
                status.success(),
                "bash -n failed for preset '{}'",
                preset.id
            );
        }
    }

    #[test]
    fn auto_expands_dependencies_for_oh_my_zsh() {
        let cfg = ScriptConfig {
            modules: vec!["oh_my_zsh".to_string()],
            ..Default::default()
        };
        let rendered = render_script(&cfg, true, None).unwrap();
        assert!(rendered.resolved.effective_set.contains("pkg_zsh"));
        assert!(rendered.resolved.effective_set.contains("pkg_git"));
        assert!(rendered.resolved.effective_set.contains("pkg_curl"));
        assert!(rendered.resolved.auto_added_deps.contains_key("pkg_zsh"));
    }

    #[test]
    fn rejects_empty_modules_when_required() {
        let cfg = ScriptConfig::default();
        assert!(render_script(&cfg, true, None).is_err());
        assert!(render_script(&cfg, false, None).is_ok());
    }

    #[test]
    fn fixes_needrestart_perl_syntax_and_fail2ban_readiness_wait() {
        let mut cfg = ScriptConfig {
            modules: crate::catalog::MODULES
                .iter()
                .map(|m| m.id.to_string())
                .collect(),
            ..Default::default()
        };
        cfg.options.hostname = "debian-test-all".to_string();
        cfg.options.docker_ufw_hardening = true;
        cfg.options.enable_corepack = true;
        cfg.options.continue_on_cli_error = false;
        cfg.options.ssh_public_keys = vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@test".to_string(),
        ];

        let rendered = render_script(&cfg, true, Some("13")).expect("all modules render");
        let s = &rendered.script;

        // needrestart: valid Perl hashref assignment, never string concatenation, suspended during provisioning
        assert!(s.contains("export NEEDRESTART_SUSPEND=1"));
        assert!(s.contains(r#"$nrconf{override_rc}{qr(^ssh(\.service)?$)} = 0;"#));
        assert!(!s.contains("$nrconf{override_rc} .="));

        // fail2ban: syntax validation, diff-aware restart, bounded socket readiness loop
        assert!(s.contains("fail2ban-client -t"));
        assert!(!s.contains("systemctl enable --now fail2ban"));
        assert!(s.contains("for f2b_attempt in $(seq 1 30); do"));
        assert!(s.contains("journalctl -u fail2ban -n 25"));

        // Idempotency guards across packages, runtimes, CLIs, and SSH rollback
        assert!(s.contains("apt_install_missing fail2ban python3-systemd nftables"));
        assert!(s.contains(r#"if [[ ! -x "/root/miniforge3/bin/conda" ]]; then"#));
        assert!(s.contains("if command -v claude >/dev/null 2>&1; then"));
        assert!(s.contains("if command -v codex >/dev/null 2>&1; then"));
        assert!(s.contains("trap - ERR\n  set +euo pipefail"));
        assert!(s.contains("INSTALLED_NODE=\"$(nvm version 'lts/*' 2>/dev/null)\" || true"));
        assert!(s.contains("set -euo pipefail\n  trap 'on_err $LINENO' ERR"));
        assert!(!s.contains("|| echo N/A"));
        assert!(s.contains("if [[ \"$INSTALLED_NODE\" == v* ]]; then"));
        assert!(s.contains("&& [[ -s \"$tmp_cli\" ]]"));
        assert!(s.contains("CI=true CODEX_NON_INTERACTIVE=1 setsid -w"));
        assert!(s.contains("run_cli_non_interactive sh \"$tmp_cli\""));
        assert!(s.contains("^permitrootlogin (prohibit-password|without-password)$"));
        assert!(!s.contains("local TEE_PID="));
        assert!(!s.contains("local LOG_PIPE_DIR="));
        assert!(s.contains(r#"if [[ -n "${TEE_PID:-}" ]]; then"#));
        assert!(s.contains("rollback_ssh_conf()"));

        // PATH must include /root/.local/bin BEFORE probing uv
        let path_pos = s
            .find(r#"ensure_root_path "/root/.local/bin""#)
            .expect("ensure_root_path for /root/.local/bin");
        let uv_pos = s
            .find("if ! command -v uv >/dev/null 2>&1; then")
            .expect("uv check");
        assert!(path_pos < uv_pos, "PATH must be updated before probing uv");

        // All 30 modules combined must pass real `bash -n`
        let tmp = std::env::temp_dir().join("bastion-test-all-modules.sh");
        std::fs::write(&tmp, s).expect("write temp all-modules script");
        let status = std::process::Command::new("bash")
            .arg("-n")
            .arg(&tmp)
            .status()
            .expect("run bash -n");
        let _ = std::fs::remove_file(&tmp);
        assert!(status.success(), "bash -n failed for all-modules script");
    }
}
