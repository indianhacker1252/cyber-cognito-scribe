#!/usr/bin/env bash
# Existing installation only. Never regenerates credentials or removes volumes.
set -euo pipefail
cd "$(dirname "$0")"
[ -s .env ] || { echo 'Missing original .env; stop and restore it.' >&2; exit 1; }
[ -d app/src ] || { echo 'Missing dashboard source; extract the complete update archive.' >&2; exit 1; }
set -a; . ./.env; set +a
for key in PUBLIC_URL ANON_KEY SERVICE_ROLE_KEY RUNTIME_SECRET GEMINI_API_KEY; do
  [ -n "${!key:-}" ] || { echo "Missing $key; restore your existing configuration." >&2; exit 1; }
done
chmod 600 .env
BACKUP="$HOME/cyberscope-backups/$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"; chmod 700 "$BACKUP"
cp -p .env "$BACKUP/environment.backup"
echo 'Backing up the existing database before restart...'
sudo docker compose exec -T db pg_dump -U postgres -d postgres --no-owner > "$BACKUP/database.sql"
chmod 600 "$BACKUP/database.sql"
[ -s "$BACKUP/database.sql" ] || { echo 'Database backup failed; nothing restarted.' >&2; exit 1; }
echo 'Stopping old external job dispatcher (if installed)...'
sudo systemctl disable --now cyberscope-job-worker.service 2>/dev/null || true
# Do not let old runtime continue a scan while its source/config is being updated.
sudo docker compose stop agent watcher
# Sequential builds reduce peak memory on small VPS machines.
echo 'Building dashboard...'
sudo docker compose build gateway
echo 'Building agent and watcher...'
sudo docker compose build agent watcher
echo 'Restarting functions with the updated sources...'
sudo docker compose up -d --force-recreate functions gateway
sudo docker compose up -d --force-recreate agent watcher
for service in db auth rest functions gateway agent watcher; do
  id=$(sudo docker compose ps -q "$service")
  [ -n "$id" ] || { echo "$service is missing; check compose logs." >&2; exit 1; }
  state=$(sudo docker inspect --format '{{.State.Status}}' "$id")
  [ "$state" = running ] || { echo "$service is $state; update needs attention." >&2; exit 1; }
done
sudo docker compose ps
echo "Update started. Private backup: $BACKUP"
echo 'Watch: sudo docker compose logs --tail 60 -f watcher agent'
echo 'Open System Health for watcher decisions. Live scanning still needs verification.'
