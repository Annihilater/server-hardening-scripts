#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== System Update + Unattended Upgrades (non-interactive) ==="

  export DEBIAN_FRONTEND=noninteractive
  export APT_LISTCHANGES_FRONTEND=none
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
      apt_get install -y "${missing[@]}"
    else
      echo "Required packages already installed ($*), skipping install."
    fi
  }

  if command -v debconf-set-selections >/dev/null 2>&1; then
    echo "unattended-upgrades unattended-upgrades/enable_auto_updates boolean true" | debconf-set-selections
  fi

  # Prevent needrestart from restarting sshd (valid Perl hashref syntax; written before apt runs)
  mkdir -p /etc/needrestart/conf.d
  cat > /etc/needrestart/conf.d/99-no-ssh-restart.conf << 'EOF'
$nrconf{override_rc}{qr(^ssh(\.service)?$)} = 0;
EOF

  apt_get update

  # Upgrade while keeping local modified configs (safer for SSH etc.)
  apt_get -o Dpkg::Options::="--force-confdef" \
          -o Dpkg::Options::="--force-confold" \
          full-upgrade -y

  apt_install_missing unattended-upgrades apt-listchanges needrestart

  cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

  dpkg-reconfigure -f noninteractive unattended-upgrades || true

  echo "System update completed (non-interactive)."
}

main "$@"
