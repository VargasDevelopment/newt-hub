-- Run as postgres in the dedicated hub database. This transaction can also
-- be rerun after a restart or to rotate the three login passwords.
\set ON_ERROR_STOP on
\getenv owner_password HUB_OWNER_PASSWORD
\getenv app_password HUB_APP_PASSWORD
\getenv backup_password HUB_BACKUP_PASSWORD

BEGIN;
-- Failed role statements must not send passwords to the server log.
SET LOCAL log_min_error_statement = 'panic';
SELECT format('CREATE ROLE %I', role_name)
FROM (VALUES ('hub_owner'), ('hub_app'), ('hub_backup')) AS roles(role_name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = role_name)
\gexec

ALTER ROLE hub_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_password';
ALTER ROLE hub_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
ALTER ROLE hub_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'backup_password';

ALTER DATABASE hub OWNER TO hub_owner;
REVOKE ALL ON DATABASE hub FROM PUBLIC, hub_app, hub_backup;
GRANT CONNECT ON DATABASE hub TO hub_app, hub_backup;
ALTER SCHEMA public OWNER TO pg_database_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC, hub_app, hub_backup;
GRANT USAGE ON SCHEMA public TO hub_app, hub_backup;

\i /usr/local/share/newt-hub/grant-roles.sql
COMMIT;
