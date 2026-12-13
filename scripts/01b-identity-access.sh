#!/usr/bin/env bash
# Parts 4/5: identity and access - groups, users, SSH keys, MFA, password policy, firewall.
# SSH and MFA are added only for the admin account; the desktop login and sudo are not touched.
source "$(dirname "$0")/common.sh"; need_root

# 1) RBAC: permissions are given to groups, and users only get rights by membership.
for g in edu_admins edu_staff edu_students; do
  getent group "$g" >/dev/null || groupadd "$g"
done

# add_user NAME GROUP - no password is set, so the account cannot log in with one.
add_user() {
  id "$1" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$1"
  usermod --append --groups "$2" "$1"     # --append keeps any other groups
}
add_user eduadmin   edu_admins
add_user edustaff   edu_staff
add_user edustudent edu_students
for u in eduadmin edustaff edustudent; do id "$u"; passwd --status "$u"; done
log "Section 1 done: groups and users"
# Decision: eduadmin gets NO sudo. It is the remote account (SSH key + one-time code) for checks.
# System changes are made locally by the laptop owner with sudo, so a stolen key and code still
# cannot become root.

# 2) SSH: keys only, no root login, only the edu_admins group may log in.
apt_install openssh-server libpam-google-authenticator
OWNER="${SUDO_USER:-}"
if [[ -n "$OWNER" && "$OWNER" != root ]]; then
  # The person running this script gets a key to log in as eduadmin (lab key, no passphrase).
  OHOME="$(getent passwd "$OWNER" | cut -d: -f6)"; KEY="$OHOME/.ssh/id_ed25519_edu"
  install -d -m 700 -o "$OWNER" -g "$(id -gn "$OWNER")" "$OHOME/.ssh"
  [[ -f "$KEY" ]] || sudo -u "$OWNER" ssh-keygen -q -t ed25519 -N '' -C "eduadmin-access" -f "$KEY"
  install -d -m 700 -o eduadmin -g eduadmin /home/eduadmin/.ssh
  AK=/home/eduadmin/.ssh/authorized_keys; touch "$AK"
  grep -qxF "$(cat "$KEY.pub")" "$AK" || cat "$KEY.pub" >> "$AK"
  chown eduadmin:eduadmin "$AK"; chmod 600 "$AK"
fi
F=/etc/ssh/sshd_config.d/10-edu.conf          # read before sshd_config: the first value wins
cat > "$F" <<'EOF'
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication yes
UsePAM yes
AuthenticationMethods publickey,keyboard-interactive
AllowGroups edu_admins
MaxAuthTries 3
LoginGraceTime 30
EOF
sshd -t || { rm -f "$F"; echo "sshd config invalid - removed, nothing changed." >&2; exit 1; }
log "Section 2 done: SSH keys only, no root, AllowGroups edu_admins"

# 3) MFA: a time-based code (TOTP) after the key, for SSH ONLY (/etc/pam.d/sshd).
P=/etc/pam.d/sshd
[[ -f "$P.edu-orig" ]] || cp -p "$P" "$P.edu-orig"            # restore: cp -p $P.edu-orig $P
grep -q pam_google_authenticator "$P" || sed -i '1i auth required pam_google_authenticator.so' "$P"
sed -i 's/^@include common-auth$/# &   (edu: key + one-time code replace the password for SSH)/' "$P"
if [[ ! -f /home/eduadmin/.google_authenticator ]]; then
  echo; echo "== Scan this QR code with an authenticator app. Keep the emergency codes private. =="
  sudo -u eduadmin -H google-authenticator -t -d -f -r 3 -R 30 -w 3 -Q UTF8
  echo "== Clear the screen afterwards (type: clear). =="
fi
systemctl try-restart ssh.service 2>/dev/null || true         # socket-activated: next login reads it
log "Section 3 done: SSH needs key + TOTP code"

# 4) Password policy: strength (pwquality) and ageing (login.defs, chage).
install -d /etc/security/pwquality.conf.d
cat > /etc/security/pwquality.conf.d/60-edu.conf <<'EOF'
minlen = 12
minclass = 3
maxrepeat = 3
usercheck = 1
dictcheck = 1
retry = 3
enforce_for_root
EOF
sed -i -E 's/^PASS_MAX_DAYS\s.*/PASS_MAX_DAYS\t90/; s/^PASS_MIN_DAYS\s.*/PASS_MIN_DAYS\t1/; s/^PASS_WARN_AGE\s.*/PASS_WARN_AGE\t14/' /etc/login.defs
# eduadmin is left out: it has no password (key + code only), and an "expired" password
# would block its SSH login after 90 days.
for u in edustaff edustudent; do chage --maxdays 90 --mindays 1 --warndays 14 "$u"; done
log "Section 4 done: passwords 12+ chars, 3 classes, 90-day ageing"

# 5) Firewall: deny everything incoming except SSH (rate-limited) and the portal.
# Note: ports published by Docker (80/443) bypass UFW's rules; the proxy is the only container
# that publishes ports, and the database publishes none.
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw limit 22/tcp comment 'SSH, rate-limited' >/dev/null
ufw allow 80/tcp comment 'portal, redirects to HTTPS' >/dev/null
ufw allow 443/tcp comment 'portal HTTPS' >/dev/null
ufw --force enable >/dev/null
log "Section 5 done: UFW enabled, default deny incoming"

echo; echo "== Evidence =="
sshd -T -C user=eduadmin,host=localhost,addr=127.0.0.1 | grep -Ei '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowgroups) '
grep -n pam_google_authenticator "$P"
chage -l edustudent | head -4
ufw status verbose
