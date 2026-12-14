#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== Applying sysctl hardening ==="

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
EOF

  # Apply key-by-key so read-only sysctls inside LXC/containers warn instead of aborting
  while IFS= read -r line; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    local kv="${line// /}"
    if ! sysctl -w "$kv" >/dev/null 2>&1; then
      echo "[warn] Skipped read-only or unsupported sysctl: ${kv}"
    fi
  done < /etc/sysctl.d/99-hardening.conf

  # Prevent UFW from overriding redirects/rp_filter defaults on reboot if present
  if [[ -f /etc/default/ufw ]] && grep -qE '^IPT_SYSCTL=' /etc/default/ufw; then
    if [[ -f /etc/ufw/sysctl.conf ]]; then
      if [[ ! -f /etc/ufw/sysctl.conf.pre-hardening.bak ]]; then
        cp -a /etc/ufw/sysctl.conf /etc/ufw/sysctl.conf.pre-hardening.bak
      fi
      sed -i \
        -e 's|^#\?net/ipv4/conf/all/accept_redirects=.*|net/ipv4/conf/all/accept_redirects=0|' \
        -e 's|^#\?net/ipv4/conf/default/accept_redirects=.*|net/ipv4/conf/default/accept_redirects=0|' \
        -e 's|^#\?net/ipv6/conf/all/accept_redirects=.*|net/ipv6/conf/all/accept_redirects=0|' \
        /etc/ufw/sysctl.conf || true
    fi
  fi

  echo "sysctl hardening applied."
}

main "$@"
