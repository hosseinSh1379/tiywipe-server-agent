#!/bin/bash
# Inside the disposable container (root, no network): start real services, write synthetic logs, then run the
# preview (read-only), a non-root preview (permission failure) and the execution, checking files and services.
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true
T=/w/rot.test
OUT=/tmp/out
mkdir -p "$OUT" && chmod 777 "$OUT"
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "  ok    $*"; }
ino() { stat -c %i "$1"; }
PGBIN=/usr/lib/postgresql/16/bin

echo "== start services"
mkdir -p /var/log/journal /run/systemd/journal
[ -s /etc/machine-id ] || systemd-machine-id-setup >/dev/null 2>&1 || dbus-uuidgen > /etc/machine-id 2>/dev/null || cat /proc/sys/kernel/random/uuid | tr -d - > /etc/machine-id
printf '[Journal]\nStorage=persistent\nRateLimitBurst=0\nSystemMaxFileSize=8M\n' > /etc/systemd/journald.conf
/lib/systemd/systemd-journald &
for _ in $(seq 50); do [ -S /run/systemd/journal/socket ] && break; sleep 0.2; done
[ -S /run/systemd/journal/socket ] || fail "journald didn't start"
JPID=$(pidof systemd-journald)
head -c 30M /dev/urandom | base64 -w 900 | systemd-cat -t synthetic
journalctl --flush >/dev/null 2>&1 || true
ok "journald running (pid $JPID): $(journalctl --disk-usage)"

nginx
NPID=$(cat /run/nginx.pid)
curl -sf -o /dev/null http://127.0.0.1/ || fail "nginx doesn't answer"
awk 'BEGIN{for(i=0;i<70000;i++) printf "203.0.113.%d - - [28/Dec/2026:10:%02d:%02d +0000] \"GET /item/%d HTTP/1.1\" 200 %d \"-\" \"synthetic\"\n", i%250, i%60, i%60, i, i%5000}' >> /var/log/nginx/access.log
SYN=$(grep -c synthetic /var/log/nginx/access.log)
ACC_INO=$(ino /var/log/nginx/access.log)
ok "nginx running (master $NPID), access.log $(du -h /var/log/nginx/access.log | cut -f1) with $SYN synthetic lines"

pg() { # pg <datadir> <port> <extra options>
  mkdir -p "$(dirname "$1")" && chown postgres "$(dirname "$1")"
  su postgres -c "$PGBIN/initdb -D $1 -A trust" >/dev/null
  su postgres -c "$PGBIN/pg_ctl -D $1 -l /tmp/pg-$2.out -w -o \"-p $2 -c listen_addresses='' -c unix_socket_directories=/tmp $3\" start" >/dev/null
}
pg /var/lib/pgsql/data 5432 "-c logging_collector=on -c log_directory=log -c log_filename=postgresql-%a.log"
pg /var/lib/postgresql/16/protected 5433 "-c logging_collector=on -c log_directory=log"
pg /var/lib/pgsql/nocollector 5434 ""
q() { su postgres -c "psql -h /tmp -p $1 -Atc 'select 1'"; }
[ "$(q 5432)" = 1 ] && [ "$(q 5433)" = 1 ] && [ "$(q 5434)" = 1 ] || fail "PostgreSQL doesn't answer"
PGPID=$(head -1 /var/lib/pgsql/data/postmaster.pid)
L=/var/lib/pgsql/data/log
ACTIVE="/var/lib/pgsql/data/$(awk '{print $2}' /var/lib/pgsql/data/current_logfiles)"
mk() { awk 'BEGIN{for(i=0;i<20000;i++) printf "2026-11-01 10:00:00 UTC [%d] LOG:  synthetic statement %d\n", i, i}' > "$L/$1"; chown postgres "$L/$1"; chmod 600 "$L/$1"; touch -d "$2 days ago" "$L/$1"; }
mk postgresql-old.log 40
mk postgresql-recent.log 5
mk postgresql-fresh.log 0
mk postgresql-held.log 40
tail -f "$L/postgresql-held.log" >/dev/null & HELD=$!
ACTIVE_INO=$(ino "$ACTIVE")
WAL=$(cd /var/lib/pgsql/data && find pg_wal base global -type f -exec sha256sum {} + | sha256sum)
ok "PostgreSQL clusters running (collector at /var/lib/pgsql/data, protected path, no collector); active log $ACTIVE"
snapshot() { (find /var/log/nginx "$L" -type f -printf '%p %i %s\n' | sort; cat /run/nginx.pid) | sha256sum; }

echo "== preview without root (permission failure)"
ROT_OUT=$OUT/nobody ROT_PG_DIRS=$L ROT_JOURNAL=1 setpriv --reuid=nobody --regid=nogroup --clear-groups "$T" -test.run TestRotationOnRealServices 2>&1 | tail -5
[ "$(jq '.actions|length' "$OUT/nobody-plan.json")" = 0 ] || fail "actions offered without permission: $(jq -c .actions "$OUT/nobody-plan.json")"
jq -r '.services[] | "        \(.service): \(.reason)"' "$OUT/nobody-plan.json"
ok "without permission nothing is offered, each service says why"

echo "== preview (read-only)"
BEFORE=$(snapshot)
ROT_OUT=$OUT/root ROT_PG_DIRS=$L ROT_JOURNAL=1 "$T" -test.run TestRotationOnRealServices 2>&1 | tail -5
P=$OUT/root-plan.json
jq -r '.services[] | "        \(.service) supported=\(.supported): \(.reason)"' "$P"
jq -r '.services[] | .notes[]? | "          note: \(.)"' "$P"
jq -r '.actions[] | "        action: \(.detail)  (estimate \(.estimate_bytes) bytes)"' "$P"
[ "$(snapshot)" = "$BEFORE" ] && [ "$(ino /var/log/nginx/access.log)" = "$ACC_INO" ] || fail "the preview changed files"
ok "the preview changed nothing (files, inodes, nginx pid)"
has() { jq -e "$1" "$P" >/dev/null || fail "plan: $2"; }
has '[.actions[]|select(.kind=="nginx_rotate_compress" and .resource=="/var/log/nginx/access.log")]|length==1' "nginx access.log offered"
has '[.actions[]|select(.kind=="postgresql_delete_inactive" and (.resource|endswith("postgresql-old.log")))]|length==1' "old PostgreSQL log deleted"
has '[.actions[]|select(.kind=="postgresql_compress_inactive" and (.resource|endswith("postgresql-recent.log")))]|length==1' "recent PostgreSQL log compressed"
has '[.actions[]|select(.resource|test("fresh|held|pg_wal|base/|global/"))]|length==0' "fresh, held and data files untouched"
has "[.actions[]|select(.resource==\"$ACTIVE\")]|length==0" "active PostgreSQL log untouched"
has '[.actions[]|select(.kind=="journal_rotate_vacuum")]|length==1' "journal offered"
has '[.services[]|select(.service=="postgresql" and (.reason|test("protected location")))]|length==1' "protected cluster refused"
has '[.services[]|select(.service=="postgresql" and (.reason|test("logging collector is off")))]|length==1' "stderr cluster refused"
has '.estimate_bytes > 0 and (.filesystems|length) > 0' "estimate and disk usage"
ok "plan offers exactly the expected actions and refuses the protected and stderr clusters"

echo "== execute"
JBEFORE=$(journalctl --disk-usage)
ROT_OUT=$OUT/root ROT_PG_DIRS=$L ROT_JOURNAL=1 ROT_EXECUTE=1 "$T" -test.run TestRotationOnRealServices 2>&1 | tail -5
R=$OUT/root-run.json
jq -r '.outcomes[] | "        \(.action): \(.resource) — \(.detail) (\(.bytes) bytes)"' "$R"
jq -r '"        reclaimed \(.reclaimed_bytes) bytes; free before \(.before[0].free_bytes), after \(.after[0].free_bytes)"' "$R"
jq -e '[.outcomes[]|select(.action=="failed" or .action=="restored")]|length==0' "$R" >/dev/null || fail "failed outcomes"
jq -e '.reclaimed_bytes > 0 and (.services_after|all(.detected))' "$R" >/dev/null || fail "run summary"

# nginx: same master, new log, rotated copy compressed losslessly, still serving.
[ "$(cat /run/nginx.pid)" = "$NPID" ] && kill -0 "$NPID" || fail "nginx master changed or stopped"
[ "$(ino /var/log/nginx/access.log)" != "$ACC_INO" ] || fail "access.log wasn't rotated"
GZ=$(ls /var/log/nginx/access.log-*.gz)
gzip -t "$GZ" && [ "$(zcat "$GZ" | grep -c synthetic)" = "$SYN" ] || fail "compressed copy incomplete"
ls /var/log/nginx | grep -Eq '^access\.log-[0-9-]+$' && fail "uncompressed rotated copy left"
[ "$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1/?after-rotation")" = 200 ] || fail "nginx stopped answering"
sleep 0.5
grep -q after-rotation /var/log/nginx/access.log || fail "nginx doesn't write to the new access.log"
ok "nginx: master $NPID kept running and serving, writes to the new access.log, all $SYN lines in $(basename "$GZ")"

# PostgreSQL: only the two eligible inactive files changed.
[ ! -e "$L/postgresql-old.log" ] || fail "old log not deleted"
[ ! -e "$L/postgresql-recent.log" ] && gzip -t "$L/postgresql-recent.log.gz" && [ "$(zcat "$L/postgresql-recent.log.gz" | wc -l)" = 20000 ] || fail "recent log not compressed losslessly"
[ "$(stat -c '%U %a' "$L/postgresql-recent.log.gz")" = "postgres 600" ] || fail "owner/mode of the compressed log: $(stat -c '%U %a' "$L/postgresql-recent.log.gz")"
[ -e "$L/postgresql-fresh.log" ] && [ -e "$L/postgresql-held.log" ] && [ "$(ino "$ACTIVE")" = "$ACTIVE_INO" ] || fail "a protected PostgreSQL log changed"
[ "$(cd /var/lib/pgsql/data && find pg_wal base global -type f -exec sha256sum {} + | sha256sum)" = "$WAL" ] || fail "data or WAL files changed"
[ "$(head -1 /var/lib/pgsql/data/postmaster.pid)" = "$PGPID" ] && [ "$(q 5432)" = 1 ] || fail "PostgreSQL restarted or stopped answering"
ls "$L" | grep -q tidywipe && fail "temporary files left"
ok "PostgreSQL: old log deleted, recent log compressed (postgres 600), active/fresh/held logs, data and WAL unchanged, postmaster $PGPID still answering"

# journald: same process, journal smaller, still logging.
[ "$(pidof systemd-journald)" = "$JPID" ] || fail "journald restarted"
echo after-vacuum | systemd-cat -t synthetic && sleep 0.5 && journalctl -t synthetic | grep -q after-vacuum || fail "journald stopped logging"
jq -e '[.outcomes[]|select(.action=="vacuumed" and .bytes>0)]|length==1' "$R" >/dev/null || fail "journal not vacuumed"
ok "journald: pid $JPID kept running and logging; $JBEFORE → $(journalctl --disk-usage)"

kill "$HELD" 2>/dev/null || true
echo "ALL PASSED"
