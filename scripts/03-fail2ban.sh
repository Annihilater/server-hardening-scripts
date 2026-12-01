#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== Installing Fail2ban ==="

  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=l

  apt_get() {
    apt-get -o DPkg::Lock::Timeout=300 "$@"
  }

  local ssh_port=""
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    ssh_port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
  fi
  if [[ -z "$ssh_port" ]] && command -v sshd >/dev/null 2>&1; then
    ssh_port="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')"
  fi
  ssh_port="${ssh_port:-22}"

  apt_get update
  apt_get install -y fail2ban python3-systemd nftables

  local ban_action="nftables-multiport"
  local ban_allports="nftables-allports"
  if ! command -v nft >/dev/null 2>&1; then
    ban_action="iptables-multiport"
    ban_allports="iptables-allports"
  fi

  cat > /etc/fail2ban/jail.d/zz-sshd-hardening.local << EOF
[sshd]
enabled = true
port = ${ssh_port}
backend = systemd
banaction = ${ban_action}
banaction_allports = ${ban_allports}
maxretry = 3
findtime = 10m
bantime = 1h
EOF

  systemctl enable --now fail2ban
  systemctl restart fail2ban
  fail2ban-client status sshd

  echo "Fail2ban configured on SSH port ${ssh_port} with ${ban_action}."
}

main "$@"
