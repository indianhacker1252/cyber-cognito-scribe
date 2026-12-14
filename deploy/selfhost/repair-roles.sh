#!/usr/bin/env bash
# Executed inside the self-hosted database container. No credentials in arguments.
set -euo pipefail
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
# Never report success after an authentication/permission error. Existing volumes
# with an unknown older administrator password must be recovered, not erased.
psql -h 127.0.0.1 -U supabase_admin -d postgres -v ON_ERROR_STOP=1 -X <<'SQL'
\getenv pgpass POSTGRES_PASSWORD
ALTER ROLE supabase_auth_admin WITH LOGIN PASSWORD :'pgpass';
ALTER ROLE authenticator WITH LOGIN PASSWORD :'pgpass';
GRANT anon, authenticated, service_role TO authenticator;
SQL
for role in supabase_auth_admin authenticator; do
  psql -h 127.0.0.1 -U "$role" -d postgres -v ON_ERROR_STOP=1 -X -tAc 'SELECT 1' >/dev/null
done
