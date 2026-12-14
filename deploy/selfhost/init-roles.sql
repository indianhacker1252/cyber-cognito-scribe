-- Self-hosted image initialization only; never run against managed Cloud auth.
-- Read the container environment explicitly: psql does not import it as variables.
\getenv pgpass POSTGRES_PASSWORD
ALTER ROLE supabase_auth_admin WITH LOGIN PASSWORD :'pgpass';
ALTER ROLE authenticator WITH LOGIN PASSWORD :'pgpass';
GRANT anon, authenticated, service_role TO authenticator;
