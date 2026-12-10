-- Initialise Postgres roles for GoTrue (auth) and PostgREST (rest).
-- Mounted into /docker-entrypoint-initdb.d/ so it runs on first DB start.
-- Uses the same POSTGRES_PASSWORD env var that docker sets for the postgres user.

-- Roles may already exist in the supabase/postgres image; CREATE IF NOT EXISTS
-- is not standard SQL for roles, so use DO blocks.

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'supabase_auth_admin') THEN
    CREATE ROLE supabase_auth_admin LOGIN NOINHERIT;
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticator') THEN
    CREATE ROLE authenticator LOGIN NOINHERIT;
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN;
  END IF;
END $$;

-- Set passwords from the env var that Docker already injected for postgres.
-- :'pg_password' is a psql variable; the entrypoint sets POSTGRES_PASSWORD.
-- But inside initdb scripts the variable is available as an env var.
-- We use dynamic SQL with current_setting or a direct ALTER.

-- The supabase/postgres image seeds POSTGRES_PASSWORD into the postgres role,
-- but not into the other roles. We sync them here.
ALTER ROLE supabase_auth_admin WITH PASSWORD :'POSTGRES_PASSWORD' LOGIN CREATEDB CREATEROLE;
ALTER ROLE authenticator WITH PASSWORD :'POSTGRES_PASSWORD' LOGIN;

-- Grant role hierarchy GoTrue and PostgREST expect.
GRANT anon TO authenticator;
GRANT authenticated TO authenticator;
GRANT service_role TO authenticator;
GRANT supabase_auth_admin TO postgres;

-- Auth schema ownership
CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION supabase_auth_admin;
GRANT ALL ON SCHEMA auth TO supabase_auth_admin;
GRANT USAGE ON SCHEMA auth TO postgres;

-- Search path for auth admin
ALTER ROLE supabase_auth_admin SET search_path = auth, public, extensions;
