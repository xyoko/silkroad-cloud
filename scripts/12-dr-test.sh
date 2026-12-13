#!/usr/bin/env bash
# Part 8: disaster-recovery test. Breaks a media file and a database table on purpose,
# restores both from the newest encrypted backup, and measures the recovery time (RTO).
# Usage: sudo scripts/12-dr-test.sh      (the portal must be running)
source "$(dirname "$0")/common.sh"; need_root
cd "$REPO"
F=/srv/edu/media/dr-test.txt; SUM=/root/.edu-dr.sha256

echo "== 1. Known-good state: test file + fresh backup"
echo "DR test $(date)" > "$F"
sha256sum "$F" > "$SUM"
scripts/06-backup.sh
BK="$(ls -1t "$BACKUP_DIR"/edu-backup-*.gpg | head -1)"
echo "Backup used: $(basename "$BK")"
echo "Courses before: $("${COMPOSE[@]}" exec -T db psql -U academy_app -d academy -tAc 'SELECT count(*) FROM courses')"

echo; echo "== 2. Failure (T0)"
T0=$(date +%s); log "DR TEST T0 $(date +%T): deleting a media file and dropping table courses"
rm "$F"
"${COMPOSE[@]}" exec -T db psql -U academy_app -d academy -c 'DROP TABLE courses CASCADE;'
echo "Portal health while broken: $(curl -sk https://localhost/health || true)"

echo; echo "== 3. Recovery"
scripts/07-restore.sh files "$BK" "${F#/}"
scripts/07-restore.sh db "$BK"
# Recovery ends when users can work again, not when the restore command returns:
# the restore restarts the app, so wait until the portal reports a healthy database.
for _ in $(seq 120); do
  curl -sk --max-time 2 https://localhost/health | grep -q '"db": "ok"' && break; sleep 1
done
T1=$(date +%s); log "DR TEST T1 $(date +%T): portal healthy again"

echo; echo "== 4. Proof"
sha256sum -c "$SUM"
echo "Courses after: $("${COMPOSE[@]}" exec -T db psql -U academy_app -d academy -tAc 'SELECT count(*) FROM courses')"
scripts/08-healthcheck.sh || true
RTO=$((T1 - T0))
log "DR TEST RESULT: recovered in ${RTO}s (target RTO 2h = 7200s)"
echo; echo "T0 $(date -d @"$T0" +%T)   T1 $(date -d @"$T1" +%T)   measured RTO: ${RTO} seconds (target 7200)"
