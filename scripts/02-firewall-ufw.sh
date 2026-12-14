#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== Configuring UFW Firewall ==="

  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=l
  export NEEDRESTART_SUSPEND=1

  apt_get() {
    apt-get -o DPkg::Lock::Timeout=300 "$@"
  }
  is_pkg_installed() {
    dpkg-query -W -f='${Status}\n' "$1" 2>/dev/null | grep -qx 'install ok installed'
  }

  # Detect active SSH port so servers already on a custom port are never locked out
  local ssh_port=""
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    ssh_port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
  fi
  if [[ -z "$ssh_port" ]] && command -v sshd >/dev/null 2>&1; then
    ssh_port="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')" || true
  fi
  ssh_port="${ssh_port:-22}"

  if ! is_pkg_installed ufw; then
    apt_get update
    apt_get install -y ufw
  else
    echo "ufw is already installed, skipping apt install."
  fi

  ufw allow "${ssh_port}/tcp" comment 'SSH'
  ufw default deny incoming
  ufw default allow outgoing
  ufw --force enable
  ufw status verbose

  echo "UFW enabled with SSH port ${ssh_port}/tcp allowed."
}

main "$@"
