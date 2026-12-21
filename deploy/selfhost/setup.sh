#!/usr/bin/env bash
# CyberScope self-hosted installer. Run from this folder: bash setup.sh
set -euo pipefail
cd "$(dirname "$0")"

command -v docker >/dev/null || { curl -fsSL https://get.docker.com | sudo sh; sudo usermod -aG docker "$USER"; }

if [ ! -f .env ]; then
  IP=$(curl -fsS https://api.ipify.org || hostname -I | awk '{print $1}')
  read -rp "Public URL of this VPS [http://$IP]: " URL; URL=${URL:-http://$IP}
  read -rsp "Gemini API key: " GKEY; echo
  [ -n "$GKEY" ] || { echo "Gemini key is required"; exit 1; }
  JWT=$(openssl rand -hex 32)
  sign() { # HS256 JWT for a Postgres role, valid 10 years
    local h p s
    h=$(printf '{"alg":"HS256","typ":"JWT"}' | openssl base64 -A | tr '+/' '-_' | tr -d '=')
    p=$(printf '{"role":"%s","iss":"supabase","iat":%d,"exp":%d}' "$1" "$(date +%s)" "$(( $(date +%s) + 315360000 ))" | openssl base64 -A | tr '+/' '-_' | tr -d '=')
    s=$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -hmac "$JWT" -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
    echo "$h.$p.$s"
  }
  cat > .env <<ENV
PUBLIC_URL=$URL
POSTGRES_PASSWORD=$(openssl rand -hex 24)
JWT_SECRET=$JWT
ANON_KEY=$(sign anon)
SERVICE_ROLE_KEY=$(sign service_role)
RUNTIME_SECRET=$(openssl rand -hex 32)
GEMINI_API_KEY=$GKEY
GEMINI_MODEL=gemini-2.5-flash
ENV
  chmod 600 .env
fi
chmod 600 .env
set -a; . ./.env; set +a
for key in PUBLIC_URL POSTGRES_PASSWORD JWT_SECRET ANON_KEY SERVICE_ROLE_KEY RUNTIME_SECRET GEMINI_API_KEY; do
  if [ -z "${!key:-}" ]; then
    echo "Missing $key in .env. Restore the original configuration; do not delete it or the database volume." >&2
    exit 1
  fi
done
# URI credentials must be encoded. Installer-generated passwords use safe hex.
if [[ ! "$POSTGRES_PASSWORD" =~ ^[a-zA-Z0-9._~-]+$ ]]; then
  echo "POSTGRES_PASSWORD contains URL-unsafe characters; use an encoded database URI before continuing." >&2
  exit 1
fi
wait_for() {
  local label=$1; shift
  local attempt
  for attempt in $(seq 1 "${SETUP_WAIT_ATTEMPTS:-60}"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep "${SETUP_WAIT_SECONDS:-2}"
  done
  echo "Timed out waiting for $label. Check docker compose logs; installation stopped." >&2
  return 1
}

echo "[1/4] Starting database and sign-in service..."
sudo docker compose up -d db
echo "    waiting for database to be healthy..."
wait_for "database" sudo docker compose exec -T db pg_isready -U postgres -h localhost

# Fresh volumes are initialized by init-roles.sql; reruns verify and repair
# using the real local administrator, never the restricted postgres role.
if ! sudo docker compose exec -T db bash /opt/cyberscope/repair-roles.sh; then
  echo "Database credential repair failed. Your data has NOT been deleted." >&2
  echo "Restore the original .env password or recover the database administrator password before rerunning." >&2
  exit 1
fi
echo "    database role logins verified"
sudo docker compose up -d --force-recreate auth rest
wait_for "sign-in service" sudo docker compose exec -T db psql -U postgres -tAc "select 1 from auth.schema_migrations limit 1"

echo "[2/4] Applying schema (first run only)..."
if ! sudo docker compose exec -T db psql -U postgres -tAc "select 1 from pg_tables where tablename='agent_sessions'" | grep -q 1; then
  for f in app/supabase/migrations/*.sql; do
    sudo docker compose exec -T db psql -U postgres -v ON_ERROR_STOP=0 -q < "$f" >/dev/null 2>>migrate-errors.log || true
  done
  sudo docker compose exec -T db psql -U postgres -c "NOTIFY pgrst, 'reload schema';" >/dev/null
  echo "    schema applied (warnings, if any, in migrate-errors.log)"
fi

echo "[3/4] Building and starting all services (first build takes 10-20 min)..."
sudo docker compose up -d --build

echo "[4/4] Checking..."
wait_for "sign-in HTTP health" curl --fail --silent --max-time 5 http://127.0.0.1/auth/v1/health
wait_for "data API" curl --fail --silent --max-time 5 -H "apikey: $ANON_KEY" -H "Authorization: Bearer $ANON_KEY" http://127.0.0.1/rest/v1/
for service in db auth rest functions gateway agent watcher; do
  state=$(sudo docker inspect --format '{{.State.Status}}' "$(sudo docker compose ps -q "$service")")
  if [ "$state" != running ]; then echo "$service is $state; installation incomplete." >&2; exit 1; fi
done
sudo docker compose ps
echo
echo "Dashboard: $PUBLIC_URL   (sign up there; first account -> make admin below)"
echo "Make admin: sudo docker compose exec db psql -U postgres -c \"insert into public.user_roles(user_id, role) select id,'admin' from auth.users order by created_at limit 1 on conflict do nothing;\""
echo "Logs:       sudo docker compose logs -f agent"
