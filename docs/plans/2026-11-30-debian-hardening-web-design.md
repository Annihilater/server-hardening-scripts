# Debian 安全加固与环境初始化平台 — 详细设计方案（v2.0 修订版）

- **文档日期**：2026-11-30（已合并安全、逻辑、性能、产品与 Cloudflare 边界全维度复核修订）
- **目标架构**：100% 纯 Cloudflare 部署（零自建服务器）— Rust Cloudflare Worker（`workers-rs 0.9.0`）+ Workers Static Assets + Cloudflare D1 + Cron Trigger
- **目标系统**：Debian 11 / 12 / 13（`x86_64` 与 `aarch64`）
- **运维模型**：单人运维（`root` 专属 + SSH 公钥登录 + 禁止所有非 `root` 用户 SSH 登录）
- **品牌与视觉定稿**：统一品牌 **`BASTION`**，内置 3 套可随时切换的主题风格（工业驾驶舱 / 瑞士建筑 / 安全控制台），每套均原生支持深色 / 浅色 / 跟随系统外观，统一收进顶栏右上角外观设置弹窗并持久化到 `localStorage`

---

## 1. 项目目标与已确认产品决策

本仓库原有 5 个 Debian 安全加固脚本（`scripts/01-system-update.sh` ~ `05-ssh-hardening.sh`）与串行入口 `full-hardening.sh`。本项目将其升级为部署在个人短域名上的全栈边缘配置平台，并在实施阶段**同步修复仓库现有的 6 个旧脚本**。

已拍板的核心产品规则：
1. **临时脚本（5 分钟有效 + 防滥用）**：公开生成，服务端硬编码 300 秒 TTL，采用 8 位去歧义 Crockford Base32 短链（`/t/<id>`），支持可选**单次即焚（`max_hits = 1`）**；防刷采用 **同源 Origin + `Content-Type: application/json` 校验 + D1 活跃条数硬上限（500 条）+ 流式 32 KB 截断 + Cloudflare Free Plan 10s WAF 限流 + 禁用 `workers.dev`/`preview_urls`**。
2. **长久脚本（个人长期复用）**：管理员口令解锁后可管理自定义短链（`/p/<slug>`），支持动态模板渲染或锁定快照、模板漂移 Diff 对比，以及可选**访问令牌保护（`/p/<slug>?k=<token>`）**。
3. **高价值运维模块全量纳入**：除原有安全加固、常用 APT 工具、Zsh/Oh My Zsh、Docker/Compose、NVM/Node、Python、Miniconda、6 个 AI CLI 外，纳入 **Swap 自动创建、Hostname 配置、SSH Keepalive、Miniforge 切换、临时脚本单次即焚、长久脚本可选访问令牌**。
4. **纯 Cloudflare 边缘架构**：单 Worker 托管前后端与定时清理，零自建服务器，一条 `wrangler deploy` 上线。

---

## 2. 总体架构与请求流

### 2.1 架构拓扑

```mermaid
flowchart TB
    Browser["用户浏览器 (Workbench / Vault)"]
    VPS["目标 Debian 服务器 (curl | bash)"]

    subgraph CF["Cloudflare Edge (仅自定义短域名, 禁用 workers.dev)"]
        WAF["WAF Rate Limiting (Free 1 条规则 / 10s 窗口)"]
        Assets["Workers Static Assets (./web 静态前端 + _headers)"]
        Worker["Rust Worker (WASM / worker 0.9.0)"]
        Cron["Cron Trigger (每 15 分钟分批清理过期临时脚本)"]
        D1["Cloudflare D1 (SQLite 强一致存储)"]
        Secret["Worker Secrets (ADMIN_TOKEN >= 24 字符)"]
    end

    Browser -->|"GET / (HTML/CSS/JS/SVG)"| Assets
    Browser -->|"API 请求"| WAF --> Worker
    VPS -->|"GET /t/:id, GET /p/:slug[?k=...]"| Worker
    Worker --> D1
    Worker --> Secret
    Cron -->|"#[event(scheduled)]"| Worker
```

### 2.2 关键架构约束与边界

- **强一致性与主路径零写阻塞**：D1 保证生成临时脚本后跨区 VPS 立即 `curl` 可读，不出现 KV 最终一致性 404。`GET /t/:id`（非即焚）与 `GET /p/:slug` 主路径仅执行单次只读 `SELECT`（精确判定 `200 / 403 / 404 / 410`），命中计数通过 `ctx.wait_until(...)` 异步更新（跳过 `HEAD` 与常见扫描 UA，吞掉写错误不阻塞脚本下发）；勾选「单次即焚」的临时脚本使用原子 `UPDATE ... WHERE kind='temp' AND slug=? AND expires_at > ? AND hit_count < max_hits RETURNING ...` 确保严格只放行 1 次。
- **彻底封堵 WAF 绕过**：`wrangler.jsonc` 强制设置 `"workers_dev": false` 与 `"preview_urls": false`，所有流量只能经由绑定了自定义短域名与 WAF 规则的 Zone 进入。
- **前后端单一事实来源**：模块元数据、分类、依赖图、参数 Schema、推荐预设全部由 Rust `src/catalog.rs` 定义，前端通过 `GET /api/catalog` 动态驱动渲染，增删工具只需维护 Rust 一侧。
- **零爬虫索引与边缘缓存护栏**：`web/` 内置 `favicon.svg`、`robots.txt`（`User-agent: *\nDisallow: /`）避免无端唤醒 Worker；`web/_headers` 统一附加 `X-Robots-Tag: noindex, nofollow`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与严格 CSP（`script-src 'self'; object-src 'none'; frame-ancestors 'none'`）；Rust 构造的 API 与脚本响应同样显式补齐安全头。

---

## 3. 工具链与仓库目录结构

### 3.1 核对后的工具链与依赖

| 组件 | 版本 | 说明 |
| :--- | :--- | :--- |
| `rustc` / `cargo` | `1.92.0`（含 `wasm32-unknown-unknown`） | 本机已安装 |
| `wrangler` | `4.169.1`（`/opt/homebrew/bin/wrangler`） | 已升级至 v4 最新版 |
| `worker`（crates.io） | `0.9.0`（`features = ["d1"]`） | Cloudflare 官方 Rust Worker SDK |
| `worker-build`（crates.io） | `0.9.0` | 编码阶段安装，打包 Rust WASM 产物 |
| `serde` / `serde_json` | `1.x` | 配置、目录与 DTO 序列化（所有可选字段加 `#[serde(default)]`） |
| `sha2` / `hex` | `0.10` / `0.4` | 脚本 SHA-256、Token 哈希、SSH 公钥指纹计算 |
| `base64` | `0.22` | OpenSSH 公钥 wire-format 结构化解码校验 |
| `subtle` | `2.x` | `ADMIN_TOKEN` 与 `/p/:slug?k=` 访问令牌常量时间比对 |
| `getrandom` | 对齐 `worker 0.9.0` 依赖树 | 基于 Web Crypto 生成密码学安全 ID 与令牌（`0.2` 用 `js` 特性，`0.3` 配套 `.cargo/config.toml` 的 `wasm_js`） |

> **实施首步验证点**：安装 `worker-build 0.9.0` 后，以最小骨架实测验证其默认输出入口文件名（`build/worker/shim.mjs` 或 `build/index.js`）再锁定 `wrangler.jsonc` 的 `"main"` 字段；同时在 `[profile.release]` 配置 `opt-level = "s"`、`lto = true`、`codegen-units = 1` 及 `wasm-opt = ["-O"]` 以压缩冷启动时间贴合 Free Plan 10ms CPU 预算。

### 3.2 目录结构

```text
server-hardening-scripts/
├── Cargo.toml
├── .cargo/config.toml                 # 若使用 getrandom 0.3 时配置 wasm_js 后端
├── wrangler.jsonc                     # Worker + Static Assets + D1 + Cron + 禁 workers_dev
├── .dev.vars.example                  # ADMIN_TOKEN 示例 (.dev.vars 进 .gitignore)
├── migrations/
│   └── 0001_init.sql                  # D1 建表与索引
├── src/
│   ├── lib.rs                         # #[event(fetch)] + #[event(scheduled)]
│   ├── catalog.rs                     # 模块目录、依赖拓扑、预设、参数元数据
│   ├── model.rs                       # ScriptConfig (含 schema_version: 1) 与 DTO
│   ├── validation.rs                  # 全字段白名单校验 + 结构化 OpenSSH 公钥解析 + sh_single_quote
│   ├── generator.rs                   # 纯函数 Bash 渲染引擎 (可原生 cargo test + bash -n)
│   ├── templates/
│   │   ├── prelude.sh                 # main() 原子包裹、root 检查、安全 tee 日志、apt_get 锁超时、品牌终端输出
│   │   ├── hardening.sh               # 系统更新、Swap、Hostname、sysctl、Fail2ban、UFW、SSH(Phase 6)、非 root 清理
│   │   ├── tools.sh                   # 合并 APT 安装、btop Debian 11 兼容检测
│   │   ├── shell.sh                   # Zsh + Oh My Zsh + 插件顺序 + usermod -s
│   │   ├── runtimes.sh                # Docker/Compose、NVM/Node、Python/pipx/uv、Miniconda/Miniforge
│   │   └── ai_clis.sh                 # herdr、pi、claude、codex、grok、agy 封装与下载超时重试
│   ├── auth.rs                        # Bearer Token 与脚本访问令牌 SHA-256 + ConstantTimeEq
│   ├── db.rs                          # D1 参数化查询、活跃数上限、原子即焚、Cron 分批清理
│   └── routes.rs                      # HTTP 路由、流式 32KB 限长、CSRF 同源保护、安全退出错误脚本
├── web/
│   ├── index.html
│   ├── favicon.svg
│   ├── robots.txt
│   ├── _headers                       # CSP + X-Robots-Tag + 字体长缓存
│   ├── styles/
│   │   ├── tokens.css                 # 色彩、字体、间距 Design Tokens
│   │   ├── layout.css                 # 顶部指挥栏 + Workbench 双栏 + Vault 视图
│   │   └── components.css             # Timeline、Bento 磁贴、Inspector、Diff 弹窗、⌘K
│   └── js/
│       ├── app.js                     # 入口与快捷键
│       ├── state.js                   # 配置状态、localStorage 草稿、规范化 LRU 预览缓存
│       ├── api.js                     # AbortController 防竞态请求封装
│       ├── highlight.js               # 纯 DOM (0 innerHTML) Bash 词法高亮器
│       ├── ssh-key.js                 # Web Crypto 实时 OpenSSH 公钥 SHA256 指纹与私钥拦截
│       ├── diff.js                    # 原生行级 Diff (模板漂移对比)
│       ├── icons.js                   # 统一 1.5px 内联 SVG 图标集
│       ├── ui-pipeline.js             # Phase 01~06 时间轴与内联参数舱
│       ├── ui-inspector.js            # Script / Preflight / Config + Dispatch 下发舱
│       └── ui-vault.js                # 长久脚本库与管理操作
├── scripts/                           # 保留并同步修复的 5 个独立基础脚本
├── full-hardening.sh                  # 保留并同步修复的一键入口
├── demo/
│   └── ui-demo.html                   # 风格确认前临时交互 Demo (确认定稿拆入 web/ 后可清理)
└── docs/plans/
    └── 2026-11-30-debian-hardening-web-design.md
```

### 3.3 `wrangler.jsonc` 配置规范

```jsonc
{
  "name": "debian-bootstrap",
  "main": "build/worker/shim.mjs",
  "compatibility_date": "2026-11-01",
  "workers_dev": false,
  "preview_urls": false,
  "build": {
    "command": "worker-build --release"
  },
  "assets": {
    "directory": "./web",
    "run_worker_first": [
      "/api/*",
      "/t/*",
      "/p/*",
      "/healthz"
    ]
  },
  "d1_databases": [
    {
      "binding": "DB",
      "database_name": "debian-bootstrap-db",
      "database_id": "REPLACE_AFTER_WRANGLER_D1_CREATE"
    }
  ],
  "triggers": {
    "crons": ["*/15 * * * *"]
  }
}
```

> 注：移除无效本地 `$schema` 引用；若 `worker-build 0.9.0` 实测入口为 `build/index.js`，实施第一步立即同步更新 `"main"`。自定义短域名通过 Cloudflare Dashboard **Custom Domains** 或 `routes: [{ "pattern": "s.yourdomain.com", "custom_domain": true }]` 绑定。

---

## 4. 模块目录与安全执行拓扑（Phase 0 ~ Phase 6）

整份生成脚本强制包裹在 `main() { ... }; main "$@"` 函数块内，确保 `curl -fsSL ... | bash` 若中途断流，Bash 不会执行半截命令。

### Phase 0：全局前置保护（自动注入，不可关闭）

1. **严格模式与 `root` 优先校验**：`#!/usr/bin/env bash`、`set -euo pipefail`、`umask 022`；在打开任何 `/var/log/` 文件**之前**先校验 `[[ "${EUID:-$(id -u)}" -eq 0 ]]`，非 `root` 给出清晰错误退出。
2. **安全日志通道（防 `tee` 挂起与丢日志）**：若开启 `enable_log_file`，保存原 `fd 3/4` 后用命名管道或显式 `TEE_PID` 转发至 `/var/log/server-bootstrap-$(date +%Y%m%d-%H%M%S).log`，并在 `EXIT` trap 中恢复 `fd 1/2`、关闭管道写端并 `wait "$TEE_PID"`；注册 `ERR` trap 打印失败行号、退出码与当前模块名。
3. **系统、架构与当前 SSH 环境探测**：
   - 解析 `/etc/os-release` 确认 Debian 系（11/12/13）与 `ARCH=$(uname -m)`（`x86_64`/`aarch64`）。
   - 探测当前活跃 SSH 端口 `CURRENT_SSH_PORT`（优先读 `$SSH_CONNECTION` 第 4 列，其次读 `sshd -T` 的 `port`，兜底 `22`）。
4. **全局非交互与防锁崩溃封装**：
   - `export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=l`（禁止在安装中途自动反复重启 `sshd` 触发 systemd 熔断）。
   - 统一 `apt_get()` 辅助函数：固定携带 `-o DPkg::Lock::Timeout=300`（解决新开 VPS 与 `cloud-init`/`apt-daily` 抢 dpkg 锁必崩问题），整次运行内 `apt-get update` 自动去重只跑一次。
   - **重要约束**：Phase 0 **绝不提前创建或写入 `/root/.zshrc`**，避免破坏后续 Oh My Zsh 初始化逻辑。
5. **统一终端视觉输出**：与网页端采用同色系 ANSI 标头、Phase 进度条与 `✓ / ! / ✗` 状态符（非 TTY 自动退化无色纯文本）。

### Phase 1：系统基础、内核与防爆破（System & Base Security）

| 模块 ID | 名称 | 详细行为与防坑设计 |
| :--- | :--- | :--- |
| `sys_update` | 系统更新与自动安全补丁 | `debconf-set-selections` 预应答、`apt_get -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" full-upgrade -y`、安装 `unattended-upgrades apt-listchanges needrestart`；写入 `/etc/needrestart/conf.d/99-no-ssh-restart.conf` 排除 `ssh` 自动重启；按需设置 `timezone`（`timedatectl set-timezone`）。 |
| `swap_setup` | Swap 自动创建（新增） | 可选大小 `1G` / `2G` / `4G`（默认 `2G`）。幂等检测 `swapon --show`，已有 swap 则跳过；否则优先 `fallocate`（失败回退 `dd`）创建 `/swapfile`，设 `chmod 600`、`mkswap`、`swapon` 并幂等写入 `/etc/fstab` 与 `vm.swappiness=10`。适合 512MB/1GB 小内存 VPS 防止 `full-upgrade`/Docker/Conda OOM。 |
| `hostname_setup` | Hostname 配置（新增） | 按白名单校验后的主机名执行 `hostnamectl set-hostname` 并幂等更新 `/etc/hosts` 中 `127.0.1.1` 记录，避免 `sudo`/本地解析慢警告。 |
| `sysctl_hardening` | 内核网络与进程加固 | 写入 `/etc/sysctl.d/99-hardening.conf`（复用 `04-sysctl.sh` 全部安全项）；可选 `enable_bbr` 先检测 `tcp_bbr` 模块可用性再启用 `fq + bbr`；逐项应用并对 LXC/OpenVZ 只读键容错不中断；若同时装 UFW，同步处理 `/etc/ufw/sysctl.conf` 避免重启后参数被覆盖。 |
| `fail2ban` | Fail2ban 防暴力破解 | 同装 `fail2ban python3-systemd nftables`（修复 Debian 12/13 缺 `python3-systemd` 必失败问题）；写入 `/etc/fail2ban/jail.d/zz-sshd-hardening.local`：`backend = systemd`、`banaction = nftables-multiport`（独立 `inet f2b-table`，彻底解耦 UFW 顺序与锁竞争；无 `nft` 时回退 `iptables-multiport`）；`port` 严格联动实际生效 SSH 端口（未勾 `ssh_hardening` 用 `CURRENT_SSH_PORT`，改端口保留旧端口时填 `old,new`）；可配 `maxretry`（`1..=20`）、`findtime`、`bantime`；启动后用 `fail2ban-client status sshd` 断言成功。 |

### Phase 2：常用 APT 工具（Core Utilities）

所有勾选包与隐式依赖包合并为**单条** `apt_get install -y ...` 提速执行：
- **隐式基础依赖 `apt_base`**（被外网安装类模块自动补齐）：`ca-certificates`, `gnupg`, `lsb-release`, `tar`, `gzip`, `xz-utils`, `unzip`
- **用户指定核心工具**：`wget`, `curl`, `vim`, `htop`, `btop`（`apt-cache show btop` 检测，Debian 11 官方源缺失时告警跳过不中断）, `iperf3`, `git`, `zsh`
- **高频可选扩展包**：`tmux`, `jq`, `ripgrep`, `build-essential`, `mtr-tiny`

### Phase 3：Shell 环境（Zsh + Oh My Zsh）

必须在运行环境与 AI CLI 之前执行：
- **`oh_my_zsh`**（自动依赖 `pkg_zsh`, `pkg_git`, `pkg_curl`）：
  - 若 `/root/.oh-my-zsh` 已存在则幂等跳过主安装。
  - **`.zshrc` 冲突修复**：检测 `/root/.zshrc` 是否已包含 `oh-my-zsh.sh`；若未包含（即便云镜像自带空 `.zshrc`），先备份为 `/root/.zshrc.pre-bootstrap.bak` 并**不传** `KEEP_ZSHRC=yes`，运行 `RUNZSH=no CHSH=no sh -c "$(curl --connect-timeout 15 --max-time 180 -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)" "" --unattended` 生成完整配置。
  - 可选白名单插件：`zsh-autosuggestions`、`zsh-syntax-highlighting`（Rust 枚举强白名单，克隆后更新 `plugins=(...)` 并强制确保 `zsh-syntax-highlighting` 位于最后一位）。
  - 可选 `set_default_shell_zsh`：使用非交互的 `usermod -s "$(command -v zsh)" root`（不依赖可能交互的 `chsh`）。

### Phase 4：容器与开发运行环境（Containers & Runtimes）

| 模块 ID | 名称 | 自动依赖 | 详细行为与防坑设计 |
| :--- | :--- | :--- | :--- |
| `docker` | Docker Engine + Compose | `pkg_curl`, `apt_base` | 若已开启 `docker_log_rotation` 且 `/etc/docker/daemon.json` 不存在，先写入 `json-file`（`max-size: 50m`, `max-file: 3`）再启动服务；安装前判 `command -v docker` 幂等跳过，下载 `https://get.docker.com` 到 `mktemp` 文件后以 `sh "$tmp" </dev/null` 安装并清理；启用 `docker` 并断言 `docker compose version`。UI 显式提示 Docker 发布端口绕过 UFW 的特性（推荐绑定 `127.0.0.1`），高级可选 `docker_ufw_hardening` 自动探测默认出口网卡并放行 `RELATED,ESTABLISHED` 与 IPv6。 |
| `nvm_node` | NVM + Node.js | `pkg_curl`, `pkg_git` | 下载固定已验证版本的官方 `nvm-sh/nvm` 安装脚本到 `/root/.nvm`（`PROFILE=/dev/null`）；由脚本幂等写入 `/root/.bashrc` 和 `/root/.zshrc`；**包裹在 `set +u ... set -u` 中** `source /root/.nvm/nvm.sh` 并安装指定 `node_version`（默认 `lts/*`）及 `nvm alias default`；可选 `enable_corepack` 兼容 Node 25+（`command -v corepack >/dev/null 2>&1 \|\| npm install -g corepack`）。 |
| `python_sys` | Python 3 系统环境 | 无 | 安装 `python3`, `python3-pip`, `python3-venv`, `python3-dev`, `pipx`（适配 Debian 12/13 PEP 668）；可选勾选 `install_uv`（安装 Astral `uv` 并把 `/root/.local/bin` 写入 rc 文件）。 |
| `conda_env` | Miniconda3 / Miniforge3（升级） | `pkg_curl` | 支持参数 `conda_distro: "miniconda" \| "miniforge"`（默认提供两者切换，Miniforge 默认 `conda-forge` 无商业 ToS）；按 `uname -m` 自动适配 `x86_64` 与 `aarch64`；下载至 `/var/tmp` 避免小 `/tmp` 爆盘；安装与 `conda init bash`/`zsh` 全部包裹在 **`set +u ... set -u`** 中并设 `CONDA_PLUGINS_AUTO_ACCEPT_TOS=yes`；可选 `conda_auto_activate_base: false`。 |

### Phase 5：AI 与开发 CLI 工具

全部工具独立勾选，自动补齐 `pkg_curl` 与 `apt_base`，统一通过安全下载封装（`curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL -o "$tmp" && <sh|bash> "$tmp" </dev/null`）并在每个工具安装前后刷新常见 PATH（`/root/.local/bin`、`/root/.grok/bin` 等），同时把 PATH 块幂等写入 `/root/.bashrc` 与 `/root/.zshrc`。支持 `continue_on_cli_error` 容错开关（开启时单个上游失败记录到最终汇总表而不中断后续 Phase 6 加固）：

- `cli_herdr`: `https://herdr.dev/install.sh` (`sh`)
- `cli_pi`: `https://pi.dev/install.sh` (`sh`)
- `cli_claude`: `https://claude.ai/install.sh` (`bash`) — UI Preflight 同步提示 `root` 下禁止 `--dangerously-skip-permissions`
- `cli_codex`: `https://chatgpt.com/codex/install.sh` (`sh`)
- `cli_grok`: `https://x.ai/cli/install.sh` (`bash`)
- `cli_agy`: `https://antigravity.google/cli/install.sh` (`bash`)

> **未验证声明**：上述 6 个上游脚本的源码及在 Debian 12/13 `root`/`aarch64` 下的真实依赖与无交互表现，将在实现验证阶段在目标环境逐一核验。

### Phase 6：网络收口、SSH 专属加固与终态校验（防锁死核心阶段）

严格按以下子顺序执行，确保任何中间故障都不留锁死风险：

1. **UFW 防火墙（`ufw_firewall`）**：
   - 安装 `ufw`，先放行目标 SSH 端口；若 `ssh_hardening` 修改了端口且开启 `ufw_keep_current_ssh_port=true`（默认开启），同步临时放行 `CURRENT_SSH_PORT` 防止当前会话被切断；再放行用户配置的 `ufw_extra_ports`，最后设 `default deny incoming`、`default allow outgoing` 并 `ufw --force enable`。
2. **SSH Root 专属密钥加固（`ssh_hardening`）**：
   - 若填写了 `ssh_public_keys`（支持多行/多把公钥），以 `700`/`600` 权限幂等写入 `/root/.ssh/authorized_keys`。
   - **云镜像“假公钥”检测**：检查 `/root/.ssh/authorized_keys` 必须存在至少一条**不带 `command=` 限制且非 `exit 142`** 的有效公钥，否则拒绝修改 `sshd` 配置并报错退出；可选开关 `strip_cloud_init_root_restriction` 备份并清理云镜像预置的阻断行。
   - **版本自适应与目录保障**：`mkdir -p /run/sshd && chmod 0755 /run/sshd`；按 `sshd -V` 动态写入 `KbdInteractiveAuthentication no`（OpenSSH >= 8.7）或 `ChallengeResponseAuthentication no`（Debian 11 / 8.4p1）。
   - 写入 `/etc/ssh/sshd_config.d/00-hardening.conf`（并确保 `/etc/ssh/sshd_config` 首部含 `Include /etc/ssh/sshd_config.d/*.conf`）：
     - `Port <ssh_port>`
     - `AllowUsers root`（**彻底禁止任何非 `root` 用户 SSH 登录**）
     - `PermitRootLogin prohibit-password`
     - `PasswordAuthentication no` + `PubkeyAuthentication yes` + `AuthenticationMethods publickey` + `PermitEmptyPasswords no`
     - `MaxAuthTries 3`、`LoginGraceTime 30`、`X11Forwarding no`
     - 若开启 `ssh_keepalive`（新增，默认开启）：`ClientAliveInterval 60`、`ClientAliveCountMax 3`
   - **语法校验 + 生效断言 + 回滚**：先跑 `sshd -t`（失败立即删 `00-hardening.conf` 回滚）；再跑 `sshd -T` 逐项断言 `permitrootlogin`、`passwordauthentication`、`allowusers`、`port` 均已按预期生效（防主配置文件顶部首匹配覆盖及 `UsePAM no` + 锁定 root 态）；若系统使用 `ssh.socket` 激活，先 `systemctl daemon-reload && systemctl restart ssh.socket` 并以 `ss -tln` 验证监听端口，未生效时才回退写入 `ssh.socket.d/override.conf`，否则执行 `systemctl reload ssh || systemctl reload sshd`。
3. **非 `root` 交互账户锁定（`disable_non_root_accounts`，可选，默认不勾）**：
   - 仅在 `ssh_hardening` 成功（或确认 `/root/.ssh/authorized_keys` 有有效非受限公钥）之后执行；遍历 `1000 <= UID < 60000` 且登录 shell 非 `nologin`/`false` 的普通账户，执行 `passwd -l` 与 `usermod -s /usr/sbin/nologin`；若 `$SUDO_USER` 非空且未确认 root 可直连，强制中止保护。
4. **最终结构化验收摘要**：输出同品牌风格验收表（OS/内核、SSH 实际监听端口、`sshd -T` 摘要、UFW 规则、Fail2ban 状态、Swap/工具版本、失败容错记录、日志路径），并醒目提示「**请保持当前会话不关闭，立刻新开终端确认 `root` 公钥登录正常**」。

---

## 5. 数据库设计（Cloudflare D1）

`migrations/0001_init.sql`：

```sql
CREATE TABLE IF NOT EXISTS scripts (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('temp', 'perm')),
    slug              TEXT NOT NULL,
    title             TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    config_json       TEXT NOT NULL,
    render_mode       TEXT NOT NULL DEFAULT 'dynamic' CHECK (render_mode IN ('dynamic', 'snapshot')),
    script_snapshot   TEXT,
    script_sha256     TEXT NOT NULL,
    access_token_hash TEXT,
    max_hits          INTEGER,
    is_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    hit_count         INTEGER NOT NULL DEFAULT 0,
    version           INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    expires_at        INTEGER,
    last_accessed_at  INTEGER,
    UNIQUE(kind, slug)
);

-- Cron 分批清理过期临时脚本 + 活跃条数硬上限统计
CREATE INDEX IF NOT EXISTS idx_scripts_temp_expires
    ON scripts(expires_at)
    WHERE kind = 'temp';

-- 长久脚本管理列表倒序查询
CREATE INDEX IF NOT EXISTS idx_scripts_perm_updated
    ON scripts(updated_at DESC)
    WHERE kind = 'perm';
```

### 关键设计细则

- **主键解耦**：`id` 统一为密码学随机 16 字节 hex（与 `slug` 彻底解耦，杜绝 `temp`/`perm` 冲突）。
- **临时脚本（`kind = 'temp'`）**：
  - `slug` 为 **8 位去歧义 Crockford Base32**（字符集 `0123456789abcdefghjkmnpqrstvwxyz`，排除 `i/l/o/u`，查询时自动转小写，冲突重试最多 3 次）。
  - `expires_at = created_at + 300`（硬编码 5 分钟）；`render_mode = 'snapshot'`；若用户开启「单次即焚」则 `max_hits = 1`，否则为 `NULL`。
  - 写入前检查未过期临时脚本总数 `COUNT(*) < 500`（超出返回 `429 Too Many Requests`）。
- **长久脚本（`kind = 'perm'`）**：
  - `slug` 正则 `^[a-z0-9][a-z0-9_-]{1,31}$`，禁止保留字（`api`, `admin`, `t`, `p`, `healthz`, `assets`, `static`, `fonts`, `js`, `styles`）。
  - `access_token_hash`：为空表示公开只读；非空时存储 32 字节随机令牌的 SHA-256 hex，访问 `/p/:slug?k=<token>` 必须匹配（常量时间比对），未提供或错误返回 `403 Forbidden`（安全退出脚本文本）。创建/重置令牌时仅返回一次明文供复制。
  - `version`：乐观锁版本号，防止双标签页并发编辑长久脚本静默覆盖。
  - `config_json`：固定包含 `"schema_version": 1`，反序列化全部可选字段使用 `#[serde(default)]`。

---

## 6. HTTP 路由与安全契约

### 6.1 脚本下发路由

| 路由 | 方法 | 行为与状态码 |
| :--- | :--- | :--- |
| `/t/:id` | `GET` | 校验临时脚本：不存在 `404`；`now >= expires_at` 或单次即焚已耗尽返回 `410 Gone`；有效返回 `200 OK`。 |
| `/p/:slug` | `GET` | 校验长久脚本：不存在 `404`；禁用或令牌缺失/不匹配返回 `403`；有效按 `render_mode` 动态渲染（实时算 SHA-256）或返回快照 `200 OK`。 |

- **响应头**：`Content-Type: text/x-shellscript; charset=utf-8`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`X-Robots-Tag: noindex, nofollow`、`X-Script-SHA256: <hex>`（动态模式实时计算）；支持 `?dl=1` 触发下载头。
- **错误响应安全退化**：`403` / `404` / `410` / `500` 均返回合法且立即退出的纯文本 Bash 错误脚本（`echo "[error] ..." >&2; exit 1`），配合 `curl -fsSL` 双重防止管道误执行错误页。

### 6.2 API 路由清单

| 路由 | 方法 | 鉴权 | 说明 |
| :--- | :--- | :--- | :--- |
| `/healthz` | `GET` | 公开 | 探活 D1 返回版本与健康状态 |
| `/api/catalog` | `GET` | 公开 | 返回模块目录、依赖、参数定义与预设方案 |
| `/api/preview` | `POST` | 公开（同源 + JSON + 32KB 截断） | 返回 `{ script, sha256, line_count, byte_size, resolved_modules, auto_added_deps, preflight_checks, touched_files }` |
| `/api/temp` | `POST` | 公开（同源 + JSON + 32KB + 活跃上限 500 + Free WAF 10s） | 接收 `{ config, burn_after_read }`，返回 `{ slug, url, command, verify_command, inspect_command, sha256, expires_at, ttl_seconds: 300, max_hits }` |
| `/api/admin/verify` | `POST` | `Bearer <ADMIN_TOKEN>` | 校验管理员口令（未配置或 `< 24` 字符时 fail-closed 返回 `503`） |
| `/api/permanent` | `GET` | `Bearer <ADMIN_TOKEN>` | 列出全部长久脚本元数据（含 `template_drifted: bool` 标记快照是否落后于当前模板） |
| `/api/permanent/:slug` | `GET` | `Bearer <ADMIN_TOKEN>` | 返回单个长久脚本配置、快照内容与当前最新模板渲染结果（供 Diff 弹窗对比） |
| `/api/permanent` | `POST` | `Bearer <ADMIN_TOKEN>` | 创建长久脚本（支持 `access_mode: "public" \| "token"`，冲突 `409`） |
| `/api/permanent/:slug` | `PUT` | `Bearer <ADMIN_TOKEN>` | 更新长久脚本（带乐观锁 `version` 校验；支持刷新快照、切换动态/快照、重置/关闭访问令牌） |
| `/api/permanent/:slug` | `DELETE` | `Bearer <ADMIN_TOKEN>` | 删除长久脚本（`204 No Content`） |

### 6.3 严格参数校验规则（`src/validation.rs`）

- `modules`：非空且全量命中静态白名单，拒绝未知 ID 与空数组。
- `ssh_port`：`1..=65535`；`ufw_extra_ports`：最多 20 条，严格校验端口数值 `1..=65535` 且端口段满足 `start < end`。
- `ssh_public_keys`：最多 10 条，逐行结构化白名单解析（算法前缀白名单 + Base64 解码核验 OpenSSH wire-format + 注释字符白名单），拒绝私钥与非法控制符，输出 `SHA256:...` 指纹。
- `hostname`：符合 RFC 1123（`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`）或为空。
- `swap_size_gb`：枚举 `1 | 2 | 4`。
- `timezone`：允许空串或合法 IANA 2–3 段路径（`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){1,2}$` 或 `UTC`）。
- `zsh_plugins`：强枚举白名单（`zsh-autosuggestions`, `zsh-syntax-highlighting`），拒绝任意字符串。
- `fail2ban_maxretry`：`1..=20`；`fail2ban_findtime` / `fail2ban_bantime`：`^[1-9][0-9]{0,4}[smhdw]$`。
- `node_version`：`"lts/*"` 或 `^[0-9]{1,2}(\.[0-9]{1,2}(\.[0-9]{1,2})?)?$`；`conda_distro`：`"miniconda" | "miniforge"`。
- 请求体一律流式读取，超过 `32 * 1024` 字节立刻中止返回 `413 Payload Too Large`。

---

## 7. 产品级前端交互与视觉体系（含多风格 Demo 验证）

前端遵循「专业运维工作台」原则：打开直接进入工作区（无冗余营销 Hero），克制的排版层级（至多 2 组字体：系统无衬线 + 等宽代码，`tabular-nums` 防数字抖动），统一 1.5px 定制内联 SVG 图标（零 Emoji），避免装饰性标签堆砌与卡片套卡片，显式属性过渡并尊重 `prefers-reduced-motion`。

### 7.1 三套备选产品风格（每套均原生支持深色 / 浅色 / 跟随系统）

主题风格与明暗外观解耦：顶栏内置「深色 / 浅色 / 跟随系统」切换开关并响应 `prefers-color-scheme`（持久化至 `localStorage`），浅色模式配套高可读性浅色代码语法高亮与低对比柔和纸面，避免生硬的“全白界面嵌黑块”割裂感。三套候选风格不仅配色不同，还区分圆角几何、网格底纹、边框语言与品牌徽标（均已在 `demo/ui-demo.html` 中提供 3 × 2 实时切换对比）：

1. **`BASTION` — 精密工业驾驶舱（Industrial Cockpit）**：工程点阵底纹、微圆角（`6px/10px`）+ 顶部微高光边；深色为曜石岩灰 `#090B0F` + 精密琥珀金 `#F59E0B`，浅色为暖钛纸白 `#F4F3EE` + 深铜琥珀 `#B45309`。
2. **`ROOTFORGE` — 瑞士建筑工程台（Swiss Technical Editorial）**：细密正交坐标网格、极克制硬朗小圆角（`2px/4px`）与高对比结构线；浅色为纯建筑纸白 `#F7F7F5` + 信号钴蓝 `#1D4ED8`，深色为冷墨岩灰 `#0B0E14` + 电光钴蓝 `#3B82F6`。
3. **`KESTREL` — 碳纤安全控制台（Security Telemetry Console）**：精细安全网格、高密度仪表左轨强调；深色为纯碳黑 `#060A0D` + 信号翡翠 `#10B981`，浅色为冷矿石灰白 `#F1F5F4` + 深林翡翠 `#047857`。

### 7.2 核心工作台结构与差异化能力

- **单行顶部指挥栏（56px）**：强辨识度品牌字标 + `Workbench / Vault` 分段切换 + `Debian 13 / 12 / 11` 目标预检切换器 + `⌘K` 快捷搜索 + 管理员解锁锁头。
- **左区（58%）— Phase 1 → Phase 6 顺序执行管线**：顶部情景预设分段条（自动 `localStorage` 草稿）；双列紧凑模块磁贴，依赖项以克制纯文本标注溯源；勾选 SSH / UFW / Swap / Conda 时就地展开上下文参数面板——SSH 公钥框内置 Web Crypto 实时 `SHA256:...` 指纹计算与私钥误贴红框阻断，UFW 端口支持回车胶囊输入与范围校验。
- **右区（42% 吸顶）— Artifact Inspector + Tactical Dispatch 下发舱**：
  - `Script`（零 `innerHTML` Bash 语法高亮 + Phase 跳转锚点 + 行号不可选 + 本地规范化配置 LRU 缓存）；
  - `Preflight`（实时安全体检条目 + 将改动的系统文件清单）；
  - `Config`（JSON 导入导出）；
  - 底部常驻下发舱：`生成 5 分钟临时脚本 ⌘↵` + `单次即焚` 开关 + `保存长久脚本`；生成后展示平滑倒计时条与三模式一键复制（`极速一键` / `SHA-256 校验` / `下载审阅`）。
- **独立 `Vault` 视图**：长久脚本表格/卡片管理、访问模式与渲染模式状态列、模板漂移 `Template Updated` 提示与原生行级 Diff 对比弹窗、安全删除确认。

---

## 8. 实施路线、验证矩阵与纯 CF 部署

### 8.1 分阶段实施（风格 Demo 拍板后执行）

1. **阶段 1 — Rust 核心引擎 + 仓库旧脚本修复**：安装 `worker-build 0.9.0` 并验证入口路径；实现 `catalog.rs`、`model.rs`、`validation.rs`、`generator.rs` 与 `src/templates/*.sh`；同步修复现有 [full-hardening.sh](file:///Users/ziji/personal/github/server-hardening-scripts/full-hardening.sh) 与 `scripts/01~05`。
2. **阶段 2 — D1、鉴权与 Worker 路由**：完成 `migrations/0001_init.sql`、`db.rs`、`auth.rs`、`routes.rs`、`lib.rs`（含 Cron 分批清理）与 `wrangler.jsonc`。
3. **阶段 3 — 正式前端拆分**：按你最终选定的视觉风格，将 Demo 拆分为生产 `web/` 目录的模块化 CSS/JS，对接全部真实后端 API，并移除临时 `demo/`。
4. **阶段 4 — 多层验证**：
   - `cargo test`（依赖解析、全部参数白名单与注入拦截用例、OpenSSH 公钥解析、常量时间鉴权、脚本快照）；
   - `bash -n`（全组合生成脚本语法检查）；
   - `worker-build --release` + `wrangler dev --test-scheduled`（本地 D1 迁移、全链路 API、5 分钟过期与单次即焚、Cron 清理端点）；
   - Debian 12/13 实机或容器验证（含 6 个第三方 AI CLI 上游脚本逐一实测）。

### 8.2 纯 Cloudflare 首次上线流程

```bash
# 1. 登录 Cloudflare
wrangler login

# 2. 创建生产 D1 数据库并把输出的 database_id 写入 wrangler.jsonc
wrangler d1 create debian-bootstrap-db

# 3. 执行远程迁移
wrangler d1 migrations apply debian-bootstrap-db --remote

# 4. 配置强管理员口令（建议 >= 32 字符，如 openssl rand -hex 24）
wrangler secret put ADMIN_TOKEN

# 5. 编译 Rust WASM 并一键发布
wrangler deploy

# 6. Cloudflare Dashboard 完成最后两项托管配置：
#    a) Worker Settings -> Domains & Routes -> 绑定自定义短域名，并确认 workers.dev 已关闭
#    b) Zone -> Security -> WAF -> Rate limiting rules -> 配 1 条免费 10s 窗口限流规则保护 /api/temp 与 /api/admin/verify
```
