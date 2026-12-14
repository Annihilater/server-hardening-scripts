#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== Installing Fail2ban ==="

  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=l
  export NEEDRESTART_SUSPEND=1

  apt_get() {
    apt-get -o DPkg::Lock::Timeout=300 "$@"
  }
  is_pkg_installed() {
    dpkg-query -W -f='${Status}\n' "$1" 2>/dev/null | grep -qx 'install ok installed'
  }
  apt_install_missing() {
    local missing=()
    local pkg
    for pkg in "$@"; do
      if ! is_pkg_installed "$pkg"; then
        missing+=("$pkg")
      fi
    done
    if [[ "${#missing[@]}" -gt 0 ]]; then
      apt_get update
      apt_get install -y "${missing[@]}"
    else
      echo "Fail2ban packages already installed ($*), skipping apt install."
    fi
  }

  local ssh_port=""
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    ssh_port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
  fi
  if [[ -z "$ssh_port" ]] && command -v sshd >/dev/null 2>&1; then
    ssh_port="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')" || true
  fi
  ssh_port="${ssh_port:-22}"

  apt_install_missing fail2ban python3-systemd nftables

  local ban_action="nftables-multiport"
  local ban_allports="nftables-allports"
  if ! command -v nft >/dev/null 2>&1; then
    ban_action="iptables-multiport"
    ban_allports="iptables-allports"
  fi

  local f2b_conf="/etc/fail2ban/jail.d/zz-sshd-hardening.local"
  local f2b_tmp
  f2b_tmp="$(mktemp)"
  cat > "$f2b_tmp" << EOF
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

  local f2b_changed=0
  if [[ ! -f "$f2b_conf" ]] || ! cmp -s "$f2b_tmp" "$f2b_conf"; then
    install -m 0644 "$f2b_tmp" "$f2b_conf"
    f2b_changed=1
  fi
  rm -f "$f2b_tmp"

  if ! fail2ban-client -t >/dev/null 2>&1; then
    echo "[error] fail2ban-client -t configuration validation failed:" >&2
    fail2ban-client -t >&2 || true
    exit 1
  fi

  systemctl enable fail2ban >/dev/null 2>&1 || systemctl enable fail2ban
  if ! systemctl is-active --quiet fail2ban; then
    systemctl start fail2ban
  elif [[ "$f2b_changed" -eq 1 ]] || ! fail2ban-client status sshd >/dev/null 2>&1; then
    systemctl restart fail2ban
  else
    echo "Fail2ban already active with unchanged sshd config; skipping restart."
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
    echo "[error] Fail2ban did not become ready or sshd jail is inactive:" >&2
    systemctl status fail2ban --no-pager >&2 || true
    journalctl -u fail2ban -n 25 --no-pager >&2 || true
    exit 1
  fi
  fail2ban-client status sshd

  echo "Fail2ban configured on SSH port ${ssh_port} with ${ban_action}."
}

main "$@"
