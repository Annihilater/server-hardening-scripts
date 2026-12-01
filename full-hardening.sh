#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  local base_url="https://raw.githubusercontent.com/Annihilater/server-hardening-scripts/main/scripts"
  echo "Running full safe hardening (excludes SSH by default for safety)..."

  # Run UFW last among safe parts so firewall rules are applied after update, sysctl, and fail2ban
  for script in 01-system-update.sh 04-sysctl.sh 03-fail2ban.sh 02-firewall-ufw.sh; do
    echo "Executing ${script}..."
    local tmp=""
    tmp="$(mktemp)"
    curl --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 -fsSL "${base_url}/${script}" -o "$tmp"
    bash "$tmp" </dev/null
    rm -f "$tmp"
  done

  echo "Done. Run 05-ssh-hardening.sh separately after confirming root key login."
}

main "$@"
