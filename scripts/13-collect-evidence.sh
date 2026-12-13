#!/usr/bin/env bash
# Collects fresh evidence for every control into evidence/final-<time>/, one file per area,
# plus SUMMARY.md with a PASS/FAIL line per check. Read-only apart from two harmless tests
# (a denied write as edustudent, and SSH login attempts that are refused).
# Never prints secrets: no passwords, passphrases, TOTP secrets or private keys.
# Usage: sudo scripts/13-collect-evidence.sh      (start the portal first)
source "$(dirname "$0")/common.sh"; need_root
set +e +o pipefail          # evidence only: one failing check must not stop the rest
D="$EVID/final-$TS"; mkdir -p "$D"; cd "$D" || exit 1
OWNER="${SUDO_USER:-root}"; OHOME="$(getent passwd "$OWNER" | cut -d: -f6)"
U="https://${PORTAL}"
S=SUMMARY.md; PASS=0; FAIL=0
echo -e "# Evidence summary\n\nCollected $(date '+%d %b %Y %H:%M') on $(hostname).\n\n| Area | Check | Result |\n|---|---|---|" > "$S"
check() {   # check AREA "DESCRIPTION" COMMAND...  -> PASS if the command succeeds
  local area="$1" what="$2"; shift 2
  if "$@" >/dev/null 2>&1; then echo "| $area | $what | PASS |" >> "$S"; PASS=$((PASS+1))
  else echo "| $area | $what | **FAIL** |" >> "$S"; FAIL=$((FAIL+1)); fi
}
sec() { echo; echo "===== $* ====="; }
as_owner() { sudo -u "$OWNER" -H "$@"; }

echo "Collecting evidence into $D ..."

# 1) Host and network
{ sec "Host"; hostnamectl; uname -r
  sec "Addresses"; ip -4 -brief addr
  sec "DNS"; getent hosts "$PORTAL" "$DBNAME_HOST"; dig +short @"$SVC_IP" "$PORTAL" 2>/dev/null
} > 01-host-network.txt 2>&1
check Network "Portal name resolves to $SVC_IP" bash -c "getent hosts $PORTAL | grep -q $SVC_IP"

# 2) Firewall
{ sec "UFW"; ufw status verbose
  sec "Listening TCP sockets"; ss -ltnp
} > 02-firewall.txt 2>&1
check Firewall "UFW active" bash -c "ufw status | grep -q 'Status: active'"
check Firewall "Default deny incoming" bash -c "ufw status verbose | grep -q 'deny (incoming)'"
check Firewall "SSH 22 rate-limited" bash -c "ufw status | grep -qE '^22/tcp +LIMIT'"
check Firewall "Database port 5432 not listening on host" bash -c "! ss -ltn | grep -q ':5432 '"

# 3) SSH and MFA
SSHO=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new)
{ sec "Effective sshd settings for eduadmin"
  sshd -T -C user=eduadmin,host=localhost,addr=127.0.0.1 | grep -Ei '^(permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowgroups|maxauthtries|logingracetime|x11forwarding|allowtcpforwarding|maxsessions|loglevel|banner) '
  sec "PAM for SSH (auth lines)"; grep -nE '^(auth|#.*common-auth|@include)' /etc/pam.d/sshd
  sec "TOTP enrolled for eduadmin (file metadata only, never its contents)"
  stat -c '%n  owner=%U  mode=%a' /home/eduadmin/.google_authenticator
  sec "Authorised key for eduadmin (fingerprint only)"; ssh-keygen -lf /home/eduadmin/.ssh/authorized_keys
  sec "Test: password-only login refused"
  as_owner ssh "${SSHO[@]}" -o PreferredAuthentications=password eduadmin@localhost true 2>&1 | tail -1
  sec "Test: root login refused"
  as_owner ssh "${SSHO[@]}" -i "$OHOME/.ssh/id_ed25519_edu" root@localhost true 2>&1 | tail -1
  sec "Test: key accepted, then the one-time code is required"
  as_owner ssh -v "${SSHO[@]}" -i "$OHOME/.ssh/id_ed25519_edu" eduadmin@localhost true 2>&1 | grep -E 'Authenticated using|Partial|can continue' | head -3
} > 03-ssh-mfa.txt 2>&1
check SSH "Password authentication off" bash -c "sshd -T | grep -qx 'passwordauthentication no'"
check SSH "Root login off" bash -c "sshd -T | grep -qx 'permitrootlogin no'"
check SSH "Only edu_admins may log in" bash -c "sshd -T | grep -qx 'allowgroups edu_admins'"
check MFA "Key + one-time code required" bash -c "sshd -T -C user=eduadmin,host=localhost,addr=127.0.0.1 | grep -qx 'authenticationmethods publickey,keyboard-interactive'"
check MFA "TOTP module in /etc/pam.d/sshd" grep -q '^auth required pam_google_authenticator.so' /etc/pam.d/sshd
check MFA "eduadmin enrolled in TOTP" test -s /home/eduadmin/.google_authenticator
check SSH "Password-only login refused (live test)" bash -c "grep -A1 'password-only' 03-ssh-mfa.txt | grep -q 'Permission denied'"
check MFA "Key alone is not enough (live test)" grep -q 'can continue: keyboard-interactive' 03-ssh-mfa.txt

# 4) Password policy
{ sec "pwquality settings"; cat /etc/security/pwquality.conf.d/*.conf
  sec "Ageing (login.defs)"; grep -E '^PASS_(MAX|MIN|WARN)' /etc/login.defs
  for u in edustaff edustudent; do sec "chage $u"; chage -l "$u"; done
  sec "Test passwords (pwscore)"
  for p in 'short1' 'alllowercaseletters' 'Silk-Road-Studio-77'; do
    printf '%-22s -> ' "$p"; echo "$p" | pwscore 2>&1 | head -1; done
} > 04-password-policy.txt 2>&1
check Passwords "Weak password rejected" bash -c "! echo short1 | pwscore"
check Passwords "Strong password accepted" bash -c "echo Silk-Road-Studio-77 | pwscore"
check Passwords "Maximum age 90 days" bash -c "grep -qE '^PASS_MAX_DAYS\s+90' /etc/login.defs"

# 5) Roles and least privilege
{ sec "Groups"; getent group edu_admins edu_staff edu_students
  for u in eduadmin edustaff edustudent; do sec "$u"; id "$u"; passwd -S "$u"; done
  sec "sudo rights of eduadmin (expect none)"; sudo -l -U eduadmin
} > 05-roles.txt 2>&1
check Roles "Three role groups exist" bash -c "getent group edu_admins && getent group edu_staff && getent group edu_students"
check Roles "eduadmin has no sudo" bash -c "sudo -l -U eduadmin | grep -q 'not allowed'"

# 6) Media storage
{ sec "Mount options"; findmnt "$MEDIA_MNT"
  sec "Permissions and ACLs"; ls -ld "$MEDIA_MNT"; getfacl -p "$MEDIA_MNT"
  sec "Test: student cannot write"; sudo -u edustudent touch "$MEDIA_MNT/.evidence-test" 2>&1
} > 06-storage.txt 2>&1
check Storage "Media mounted nodev,nosuid,noexec" bash -c "findmnt -no OPTIONS $MEDIA_MNT | grep -q nodev && findmnt -no OPTIONS $MEDIA_MNT | grep -q nosuid && findmnt -no OPTIONS $MEDIA_MNT | grep -q noexec"
check Storage "Student write denied" bash -c "! sudo -u edustudent touch $MEDIA_MNT/.evidence-test2"

# 7) TLS
{ sec "TLS 1.3 handshake"; openssl s_client -connect "$PORTAL:443" -servername "$PORTAL" -tls1_3 </dev/null 2>/dev/null | grep -E '^(New|Protocol|Cipher)|Verify return'
  sec "Certificate"; openssl s_client -connect "$PORTAL:443" -servername "$PORTAL" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
  sec "TLS 1.1 attempt (expect failure)"; openssl s_client -connect "$PORTAL:443" -tls1_1 </dev/null 2>&1 | grep -iE 'alert|error|no protocols' | head -3
  sec "HTTP redirects to HTTPS"; curl -sI "http://$PORTAL/" | grep -iE '^(HTTP|location)'
  sec "Security headers"; curl -skI "$U/login" | grep -iE '^(strict-transport|content-security|x-frame|x-content-type|referrer)'
} > 07-tls-headers.txt 2>&1
check TLS "TLS 1.3 works" bash -c "openssl s_client -connect $PORTAL:443 -tls1_3 </dev/null 2>/dev/null | grep -q TLSv1.3"
check TLS "TLS 1.1 refused" bash -c "! openssl s_client -connect $PORTAL:443 -tls1_1 </dev/null >/dev/null 2>&1"
check TLS "HTTP redirects to HTTPS" bash -c "curl -sI http://$PORTAL/ | grep -qi '^location: https'"
check TLS "HSTS header sent" bash -c "curl -skI $U/login | grep -qi strict-transport-security"

# 8) Portal and containers
{ sec "Containers"; "${COMPOSE[@]}" ps
  sec "Health"; curl -sk "$U/health"; echo
  sec "Container hardening"
  for c in $("${COMPOSE[@]}" ps -q); do
    docker inspect -f '{{.Name}}  user={{.Config.User}}  cap_drop={{.HostConfig.CapDrop}}  read_only={{.HostConfig.ReadonlyRootfs}}  security_opt={{.HostConfig.SecurityOpt}}' "$c"; done
  sec "Networks"; docker network ls --filter name=silkroad --format '{{.Name}}  internal={{.Internal}}'
} > 08-portal.txt 2>&1
check Portal "Health check reports db ok" bash -c "curl -sk $U/health | grep -q '\"db\": \"ok\"'"
check Portal "Backend network is internal" bash -c "docker network ls --filter name=silkroad --format '{{.Name}} {{.Internal}}' | grep -q 'backend true'"
check Portal "All containers drop capabilities" bash -c "! grep -E 'silkroad-(app|proxy)' 08-portal.txt | grep -v 'cap_drop=\[ALL\]'"

# 9) Encrypted vault (the passphrase is never needed or printed)
{ sec "Vault state"; mountpoint "$VAULT_MNT" 2>&1; ls -la "$VAULT_MNT"
  sec "Proof: raw image has no readable records"; "$REPO/scripts/05-vault.sh" prove
} > 09-vault.txt 2>&1
check Vault "Vault is LUKS2" bash -c "cryptsetup luksDump $VAULT_IMG | grep -q '^Version:\s*2'"
check Vault "No plaintext in raw image" bash -c "! grep -aq STUDENT-RECORD $VAULT_IMG"

# 10) Backups
LATEST="$(ls -1t "$BACKUP_DIR"/edu-backup-*.gpg 2>/dev/null | head -1)"
{ sec "Newest archives"; ls -lh "$BACKUP_DIR" | tail -6
  sec "Checksum of newest archive"; (cd "$BACKUP_DIR" && sha256sum -c "$(basename "$LATEST").sha256")
  sec "Newest archive decrypts (first entries)"; "$REPO/scripts/07-restore.sh" list latest 2>&1 | head -12
  sec "Timers"; systemctl list-timers edu-backup.timer edu-health.timer --no-pager
  sec "Backup log"; journalctl -t edu-cloud --no-pager -q | grep -E 'BACKUP (OK|FAIL)' | tail -8
} > 10-backups.txt 2>&1
check Backups "Newest backup checksum OK" bash -c "cd $BACKUP_DIR && sha256sum -c $(basename "$LATEST").sha256"
check Backups "Hourly backup timer active" systemctl is-active edu-backup.timer

# 11) Health monitoring
{ sec "Health check now"; "$REPO/scripts/08-healthcheck.sh"
  sec "Health timer"; systemctl status edu-health.timer --no-pager | head -5
} > 11-health.txt 2>&1
check Health "All health checks pass" bash -c "! grep -q 'HEALTH FAIL' 11-health.txt"
check Health "Health timer active" systemctl is-active edu-health.timer

# 12) Disaster-recovery test results (from scripts/12-dr-test.sh)
{ sec "DR test log"; journalctl -t edu-cloud --no-pager -q | grep -E 'DR TEST|RESTORE OK' | tail -12
} > 12-dr-test.txt 2>&1
check DR "A recovery test has been recorded" grep -q 'DR TEST RESULT' 12-dr-test.txt

# 13) Audit and hardening
{ sec "Lynis hardening index per audit run"
  for a in "$EVID"/audit-*; do [[ -d $a ]] && echo "$(basename "$a")  $(grep -h hardening_index "$a/lynis-summary.txt")"; done
  sec "Kernel hardening (sysctl)"; sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.sysrq fs.suid_dumpable net.ipv4.conf.all.send_redirects net.ipv4.conf.all.log_martians
  sec "auditd"; systemctl is-active auditd
  sec "Login banner"; cat /etc/issue.net
} > 13-audit-hardening.txt 2>&1
check Hardening "auditd running" systemctl is-active auditd
check Hardening "Kernel pointers hidden" bash -c "[ \$(sysctl -n kernel.kptr_restrict) = 2 ]"

echo -e "\n**$PASS passed, $FAIL failed.**\n\nFiles: $(ls -1 | grep -v SUMMARY | tr '\n' ' ')" >> "$S"
chown -R "$OWNER":"$(id -gn "$OWNER")" "$D"
log "Evidence collected in $D: $PASS passed, $FAIL failed"
echo; cat "$S"
