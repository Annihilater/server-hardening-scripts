#!/usr/bin/env bash
set -euo pipefail
umask 022

main() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "[error] Please run as root." >&2; exit 1; }

  echo "=== SSH Hardening (root key-only, non-root login disabled) ==="

  local auth_keys="/root/.ssh/authorized_keys"
  if [[ ! -s "$auth_keys" ]]; then
    echo "[fatal] ${auth_keys} does not exist or is empty. Aborting to prevent lockout." >&2
    exit 1
  fi

  # Verify at least one unrestricted valid OpenSSH public key (exclude cloud-init exit 142 / command= traps)
  if ! grep -Ev '^[[:space:]]*(#|$)|command=|exit 142' "$auth_keys" \
       | grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+'; then
    echo "[fatal] No valid unrestricted OpenSSH public key found in ${auth_keys}. Aborting to prevent lockout." >&2
    exit 1
  fi

  mkdir -p /run/sshd /etc/ssh/sshd_config.d
  chmod 0755 /run/sshd

  # Ensure sshd_config includes drop-in directory before other directives (first-match-wins)
  if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
    if [[ ! -f /etc/ssh/sshd_config.pre-hardening.bak ]]; then
      cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.pre-hardening.bak
    fi
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  fi

  # OpenSSH < 8.7 (Debian 11 / 8.4p1) uses ChallengeResponseAuthentication instead of KbdInteractiveAuthentication
  local kbd_directive="KbdInteractiveAuthentication no"
  local ssh_ver=""
  ssh_ver="$(sshd -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+' | head -n1 | sed 's/OpenSSH_//')" || true
  if [[ -n "$ssh_ver" ]]; then
    local major="${ssh_ver%%.*}"
    local minor="${ssh_ver#*.}"
    if (( major < 8 || (major == 8 && minor < 7) )); then
      kbd_directive="ChallengeResponseAuthentication no"
    fi
  fi

  local conf="/etc/ssh/sshd_config.d/00-hardening.conf"
  local conf_bak=""
  if [[ -f "$conf" ]]; then
    conf_bak="$(mktemp)"
    cp -a "$conf" "$conf_bak"
  fi
  rollback_ssh_conf() {
    if [[ -n "$conf_bak" && -f "$conf_bak" ]]; then
      mv -f "$conf_bak" "$conf"
    else
      rm -f "$conf"
    fi
  }
  cat > "$conf" << EOF
AllowUsers root
PermitRootLogin prohibit-password
PasswordAuthentication no
${kbd_directive}
PubkeyAuthentication yes
AuthenticationMethods publickey
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
ClientAliveInterval 60
ClientAliveCountMax 3
EOF

  if ! sshd -t; then
    echo "[fatal] sshd -t syntax check failed; rolling back ${conf}." >&2
    rollback_ssh_conf
    exit 1
  fi

  local effective=""
  effective="$(sshd -T)"
  if ! grep -q '^allowusers root$' <<< "$effective" \
     || ! grep -q '^passwordauthentication no$' <<< "$effective" \
     || ! grep -qE '^permitrootlogin (prohibit-password|without-password)$' <<< "$effective"; then
    echo "[fatal] Effective sshd -T assertion failed (another top-level directive may be shadowing ${conf}); rolling back." >&2
    grep -E '^(allowusers|permitrootlogin|passwordauthentication) ' <<< "$effective" >&2 || true
    rollback_ssh_conf
    exit 1
  fi
  if [[ -n "$conf_bak" ]]; then
    rm -f "$conf_bak"
  fi

  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
  else
    systemctl reload ssh || systemctl reload sshd || systemctl restart ssh || systemctl restart sshd
  fi

  echo "SSH hardened (root key-only, AllowUsers root). Keep this session open and test a new login immediately."
}

main "$@"
