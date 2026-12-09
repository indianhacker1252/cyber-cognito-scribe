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
set -a; . ./.env; set +a

echo "[1/4] Starting database and sign-in service..."
sudo docker compose up -d db auth
until sudo docker compose exec -T db psql -U postgres -tAc "select to_regclass('auth.users')" 2>/dev/null | grep -q users; do sleep 3; done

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
sleep 15
sudo docker compose ps
echo
echo "Dashboard: $PUBLIC_URL   (sign up there; first account -> make admin below)"
echo "Make admin: sudo docker compose exec db psql -U postgres -c \"insert into public.user_roles(user_id, role) select id,'admin' from auth.users order by created_at limit 1 on conflict do nothing;\""
echo "Logs:       sudo docker compose logs -f agent"
