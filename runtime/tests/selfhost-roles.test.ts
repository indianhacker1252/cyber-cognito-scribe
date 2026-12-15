import { describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Optional integration test against a private throwaway PostgreSQL cluster.
// This never reads PGHOST or connects to the managed application database.
const available = spawnSync("bash", ["-c", "command -v initdb >/dev/null && command -v pg_ctl >/dev/null && command -v runuser >/dev/null && test $(id -u) = 0"]).status === 0;
describe("self-hosted database role initialization", () => {
  (available ? it : it.skip)("initializes and resynchronizes both service passwords without granting superuser", () => {
    const dir = mkdtempSync(join(tmpdir(), "cs-private-pg-"));
    const root = new URL("../../deploy/selfhost/", import.meta.url).pathname;
    const script = `set -euo pipefail
chown nobody:nogroup "$CLUSTER"
PG_BIN=$(dirname "$(readlink -f "$(command -v postgres)")")
runuser -u nobody -- "$PG_BIN/initdb" -D "$CLUSTER/data" -U supabase_admin -A trust >/dev/null
runuser -u nobody -- "$PG_BIN/pg_ctl" -D "$CLUSTER/data" -l "$CLUSTER/server.log" -o "-k $CLUSTER -p 15439 -h 127.0.0.1" -w start >/dev/null
trap 'runuser -u nobody -- "$PG_BIN/pg_ctl" -D "$CLUSTER/data" -m immediate -w stop >/dev/null' EXIT
export PGHOST="$CLUSTER" PGPORT=15439 PGUSER=supabase_admin PGDATABASE=postgres
psql -X -v ON_ERROR_STOP=1 -q <<'SQL'
CREATE ROLE anon;
CREATE ROLE authenticated;
CREATE ROLE service_role BYPASSRLS;
CREATE ROLE supabase_auth_admin LOGIN PASSWORD 'oldpassword';
CREATE ROLE authenticator LOGIN PASSWORD 'oldpassword';
SQL
export POSTGRES_PASSWORD=fixturepassword
psql -X -v ON_ERROR_STOP=1 -q -f "$SCRIPTS/init-roles.sql"
psql -X -v ON_ERROR_STOP=1 -q -c "ALTER ROLE supabase_admin PASSWORD 'fixturepassword'"
# Force TCP to validate passwords rather than local trust.
printf 'host all all 127.0.0.1/32 scram-sha-256\\nlocal all all trust\\n' > "$CLUSTER/data/pg_hba.conf"
runuser -u nobody -- "$PG_BIN/pg_ctl" -D "$CLUSTER/data" reload >/dev/null
export PGPASSWORD=fixturepassword
for role in supabase_auth_admin authenticator; do
  psql -h 127.0.0.1 -U "$role" -X -v ON_ERROR_STOP=1 -tAc 'SELECT 1' >/dev/null
done
bash "$SCRIPTS/repair-roles.sh"
if POSTGRES_PASSWORD=wrongpassword bash "$SCRIPTS/repair-roles.sh" >/dev/null 2>&1; then exit 1; fi
# Idempotent initialization and a changed password, including SQL quoting.
export POSTGRES_PASSWORD="fixture'quoted"
psql -X -v ON_ERROR_STOP=1 -q -f "$SCRIPTS/init-roles.sql"
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -h 127.0.0.1 -U authenticator -X -v ON_ERROR_STOP=1 -tAc "SELECT rolname || ':' || rolsuper::text FROM pg_roles WHERE rolname IN ('authenticator', 'supabase_auth_admin') ORDER BY rolname"
export PGPASSWORD=wrongpassword
if psql -h 127.0.0.1 -U authenticator -X -tAc 'SELECT 1' >/dev/null 2>&1; then exit 1; fi
`;
    const result = spawnSync("bash", ["-c", script], { env: { ...process.env, PGSSLMODE: "disable", CLUSTER: dir, SCRIPTS: root }, encoding: "utf8", timeout: 30000 });
    rmSync(dir, { recursive: true, force: true });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("authenticator:false");
    expect(result.stdout).toContain("supabase_auth_admin:false");
  }, 35000);
});
