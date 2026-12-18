-- L7: least-privilege database roles. Runs AFTER 01-profiles.sql (the entrypoint sorts the file names),
-- as the bootstrap superuser (POSTGRES_USER=ecclab). LAB ONLY: the password matches the lab default.
--
--   ecclab_api      - the ONLY service that runs DDL (src/db/migrate.ts): CREATE on the schema + owner of
--                     every table it creates.
--   ecclab_relayer  - DML only (claim/complete/fail jobs, sign+persist attempts, reconcile, prune).
--   ecclab_indexer  - DML only (events, order projection, checkpoint).
--
-- The three roles are LOGIN roles; `ecclab` stays the bootstrap owner (healthcheck, init scripts) and is
-- NOT used by any service any more — change the three DATABASE_URL values in deploy/compose/stack.yml
-- (api -> ecclab_api, relayer -> ecclab_relayer, indexer -> ecclab_indexer).
--
-- Schema names are the lower-cased profiles (POSTGRES schemas), matching init-profiles.sql.
-- Re-runnable: roles are created only when missing, grants are idempotent.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ecclab_api') THEN
    CREATE ROLE ecclab_api LOGIN PASSWORD 'ecclab';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ecclab_relayer') THEN
    CREATE ROLE ecclab_relayer LOGIN PASSWORD 'ecclab';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ecclab_indexer') THEN
    CREATE ROLE ecclab_indexer LOGIN PASSWORD 'ecclab';
  END IF;
END
$$;

DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO ecclab_api, ecclab_relayer, ecclab_indexer', current_database());
END
$$;

DO $$
DECLARE
  s    text;
  obj  record;
BEGIN
  FOREACH s IN ARRAY ARRAY['standard','fixed','d_missing_validation','e_nonce_bias','f_vulnerable_build','g_weak_policy'] LOOP
    -- every service may resolve the profile schema (the connection sets search_path to it)
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO ecclab_api, ecclab_relayer, ecclab_indexer', s);

    -- api: DDL + DML
    EXECUTE format('GRANT CREATE ON SCHEMA %I TO ecclab_api', s);
    EXECUTE format('GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I TO ecclab_api', s);
    EXECUTE format('GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I TO ecclab_api', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab IN SCHEMA %I GRANT ALL PRIVILEGES ON TABLES TO ecclab_api', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab IN SCHEMA %I GRANT ALL PRIVILEGES ON SEQUENCES TO ecclab_api', s);
    -- the api creates the tables from now on, so new objects are owned by ecclab_api
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab_api IN SCHEMA %I GRANT ALL PRIVILEGES ON TABLES TO ecclab_api', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab_api IN SCHEMA %I GRANT ALL PRIVILEGES ON SEQUENCES TO ecclab_api', s);

    -- relayer / indexer: DML only, never DDL
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO ecclab_relayer, ecclab_indexer', s);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO ecclab_relayer, ecclab_indexer', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ecclab_relayer, ecclab_indexer', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab IN SCHEMA %I GRANT USAGE, SELECT ON SEQUENCES TO ecclab_relayer, ecclab_indexer', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab_api IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ecclab_relayer, ecclab_indexer', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE ecclab_api IN SCHEMA %I GRANT USAGE, SELECT ON SEQUENCES TO ecclab_relayer, ecclab_indexer', s);

    -- A volume that already had migrations applied holds objects owned by `ecclab`; the api must own
    -- them to run the next ALTER TABLE, so hand them over. No-op on a fresh volume.
    FOR obj IN
      SELECT c.relkind, n.nspname, c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_roles r ON r.oid = c.relowner
       WHERE n.nspname = s AND r.rolname = 'ecclab' AND c.relkind IN ('r', 'p', 'S')
    LOOP
      IF obj.relkind = 'S' THEN
        EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO ecclab_api', obj.nspname, obj.relname);
      ELSE
        EXECUTE format('ALTER TABLE %I.%I OWNER TO ecclab_api', obj.nspname, obj.relname);
      END IF;
    END LOOP;
  END LOOP;
END
$$;
