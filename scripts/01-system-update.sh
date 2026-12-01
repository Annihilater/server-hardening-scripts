#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== System Update + Unattended Upgrades (non-interactive) ==="

  export DEBIAN_FRONTEND=noninteractive
  export APT_LISTCHANGES_FRONTEND=none
  export NEEDRESTART_MODE=l

  apt_get() {
    apt-get -o DPkg::Lock::Timeout=300 "$@"
  }

  echo "unattended-upgrades unattended-upgrades/enable_auto_updates boolean true" | debconf-set-selections

  apt_get update

  # Upgrade while keeping local modified configs (safer for SSH etc.)
  apt_get -o Dpkg::Options::="--force-confdef" \
          -o Dpkg::Options::="--force-confold" \
          full-upgrade -y

  apt_get install -y unattended-upgrades apt-listchanges needrestart

  # Prevent needrestart from repeatedly restarting sshd mid-provisioning
  mkdir -p /etc/needrestart/conf.d
  cat > /etc/needrestart/conf.d/99-no-ssh-restart.conf << 'EOF'
$nrconf{override_rc} .= '|^\s*ssh(\.service)?\s*$';
EOF

  cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

  dpkg-reconfigure -f noninteractive unattended-upgrades || true

  echo "System update completed (non-interactive)."
}

main "$@"
