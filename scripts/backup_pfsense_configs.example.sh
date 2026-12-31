#!/usr/bin/env bash
# Automated Every-2H pfSense + AdGuardHome Config Backup (Sanitized Example)
# Copy this script to your backup server, replace the placeholder sites/paths/key,
# chmod +x it, and schedule via cron:
#   10 */2 * * * /path/to/backup_pfsense_configs.sh >/dev/null 2>&1

set -euo pipefail

BASE="${BACKUP_DIR:-/var/backups/pfsense_configs}"
LOG="${LOG_FILE:-/var/log/pfsense_backup.log}"
KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519}"
SSH_USER="${SSH_USER:-root}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"
TS="$(date +%Y%m%d-%H%M%S)"
OPTS="-i $KEY -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"

# Format: "folder_name:firewall_ip" (replace with your own sites)
declare -a SITES=(
  "fw1_primary:192.0.2.1"
  "fw2_branch:198.51.100.1"
  "fw3_remote:203.0.113.1"
)

mkdir -p "$BASE"
ok=0
fail=0
echo "=== RUN $TS ===" >> "$LOG"

for entry in "${SITES[@]}"; do
  name="${entry%%:*}"
  ip="${entry##*:}"
  dir="$BASE/$name"
  mkdir -p "$dir"

  # 1. pfSense config.xml
  if scp $OPTS "${SSH_USER}@${ip}:/conf/config.xml" "$dir/config-${TS}.xml" >>"$LOG" 2>&1 \
     && [ -s "$dir/config-${TS}.xml" ]; then
    ln -sf "config-${TS}.xml" "$dir/config-latest.xml"
    sz=$(stat -c%s "$dir/config-${TS}.xml")
    echo "OK   $name ($ip) config.xml ${sz}B" >> "$LOG"
    ok=$((ok + 1))
  else
    echo "FAIL $name ($ip) config.xml" >> "$LOG"
    fail=$((fail + 1))
  fi

  # 2. AdGuardHome.yaml (optional — skips gracefully if not present)
  if scp $OPTS "${SSH_USER}@${ip}:/opt/AdGuardHome/AdGuardHome.yaml" "$dir/AdGuardHome-${TS}.yaml" >>"$LOG" 2>&1 \
     && [ -s "$dir/AdGuardHome-${TS}.yaml" ]; then
    ln -sf "AdGuardHome-${TS}.yaml" "$dir/AdGuardHome-latest.yaml"
    sz2=$(stat -c%s "$dir/AdGuardHome-${TS}.yaml")
    echo "OK   $name ($ip) AdGuardHome.yaml ${sz2}B" >> "$LOG"
  else
    echo "WARN $name ($ip) AdGuardHome.yaml not fetched" >> "$LOG"
  fi

  # 3. Retention cleanup
  find "$dir" -maxdepth 1 -type f \( -name 'config-2*.xml' -o -name 'AdGuardHome-2*.yaml' \) \
    -mtime +"$RETENTION_DAYS" -delete
done

echo "SUMMARY ok=${ok}/${#SITES[@]} fail=${fail} ts=${TS}" >> "$LOG"
echo "SUMMARY ok=${ok}/${#SITES[@]} fail=${fail} ts=${TS}"
