# BASTION · Debian Hardening & Provisioning Platform

100% 纯 Cloudflare 部署的 Debian 11 / 12 / 13 安全加固与常用工具初始化平台（Rust Cloudflare Worker + Workers Static Assets + Cloudflare D1 + Cron Trigger），同时保留独立可直连的 `scripts/` 基础加固脚本。

## 核心能力

- **单人 `root` 专属安全加固**：强制 `AllowUsers root` + `PermitRootLogin prohibit-password` + `PasswordAuthentication no` + `AuthenticationMethods publickey`，内置非受限公钥强校验（拦截云镜像 `exit 142` / `command=` 假公钥）、OpenSSH `< 8.7` 自动降级（兼容 Debian 11）、`sshd -t` 与 `sshd -T` 双重断言失败回滚、SSH 端口自动联动 UFW 与 Fail2ban（`python3-systemd` + `nftables-multiport`）。
- **常用工具与运行环境一键编排**：
  - 基础加固：系统全量非交互更新（`DPkg::Lock::Timeout=300` + `NEEDRESTART_MODE=l` 防 `sshd` 熔断）、Swap 自动创建（1G/2G/4G）、Hostname、sysctl + 可选 BBR、Fail2ban、UFW、可选锁定非 `root` 交互账户。
  - 常用 APT 工具：`wget`, `curl`, `vim`, `htop`, `btop`（Debian 11 自动安全跳过）, `iperf3`, `git`, `zsh`, `tmux`, `jq`, `ripgrep`, `build-essential`。
  - Shell 与运行环境：非交互 Oh My Zsh（白名单插件 + `usermod -s`）、Docker + Compose（日志轮转）、NVM + Node.js（`set +u` 兼容 + Node 25+ Corepack）、Python 3（`pipx` + 可选 `uv`）、Miniconda / Miniforge（自动适配 `x86_64`/`aarch64`）。
  - AI / 开发 CLI：`herdr`、`pi`、`claude code`、`codex cli`、`grok cli`、`agy cli`（安全临时文件下载、超时重试、可选单工具容错继续）。
- **5 分钟临时脚本 & 个人长久脚本**：
  - 临时脚本 `/t/<8位去歧义ID>`：硬编码 300 秒过期，支持单次即焚（`max_hits = 1`），过期返回 `410` 及安全退出脚本文本；每 15 分钟 Cron 自动分批清理。
  - 长久脚本 `/p/<slug>`：通过 `ADMIN_TOKEN`（SHA-256 + 常量时间比对）管理，支持动态跟随模板或锁定快照、模板漂移 Diff 对比以及可选访问令牌 `/p/<slug>?k=<token>`。
- **内置三套产品主题 × 深浅自动双模**：顶栏右上角一键切换「工业驾驶舱 / 瑞士建筑 / 安全控制台」与「浅色 / 深色 / 自动」。

## 本地开发与联调

前置依赖：`rustc`（含 `wasm32-unknown-unknown`）、`worker-build 0.9.0`、`wrangler v4`。

```bash
# 1. 运行 Rust 单元测试（包含所有预设生成脚本的 bash -n 校验）
cargo test

# 2. 复制本地密钥文件（.dev.vars 已被 gitignore）
cp .dev.vars.example .dev.vars

# 3. 初始化本地模拟 D1 数据库
wrangler d1 migrations apply bastion-db --local

# 4. 启动本地 Worker + D1 + 静态前端（支持 --test-scheduled 测 Cron）
wrangler dev --test-scheduled
```

打开 `http://127.0.0.1:8787` 即可使用完整前后端。

## 纯 Cloudflare 生产部署（零自建服务器）

```bash
# 1. 登录 Cloudflare
wrangler login

# 2. 创建生产 D1 数据库，将输出的 database_id 填入 wrangler.jsonc
wrangler d1 create bastion-db

# 3. 执行远程数据库迁移
wrangler d1 migrations apply bastion-db --remote

# 4. 设置强管理员口令（要求 >= 24 字符，例如 openssl rand -hex 24）
wrangler secret put ADMIN_TOKEN

# 5. 编译 Rust WASM 并一键发布
wrangler deploy
```

最后在 Cloudflare Dashboard 完成两项托管设置：
1. **Workers & Pages → Settings → Domains & Routes**：绑定你的自定义短域名（`wrangler.jsonc` 已关闭 `workers_dev` 与 `preview_urls` 防止绕过 WAF）。
2. **Zone → Security → WAF → Rate limiting rules**：添加 1 条免费 10 秒窗口限流规则保护 `/api/temp` 与 `/api/admin/verify`。

## 独立基础加固脚本（GitHub Raw 直连）

原有的独立脚本已同步修复并保留：

```bash
curl -fsSL https://raw.githubusercontent.com/Annihilater/server-hardening-scripts/main/full-hardening.sh | bash
```

- `scripts/01-system-update.sh` — 非交互更新 + 自动安全补丁 + 禁止 `needrestart` 重启 `ssh`
- `scripts/02-firewall-ufw.sh` — 自动检测当前 SSH 端口并启用 UFW
- `scripts/03-fail2ban.sh` — Fail2ban（`python3-systemd` + `nftables-multiport`）
- `scripts/04-sysctl.sh` — 内核网络加固（兼容 LXC 只读项 + 同步 UFW sysctl）
- `scripts/05-ssh-hardening.sh` — `AllowUsers root` + 仅密钥登录 + 公钥检查 + `sshd -t`/`sshd -T` 回滚保护
