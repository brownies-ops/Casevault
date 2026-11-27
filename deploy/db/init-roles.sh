#!/bin/sh
# Runs once, when the database directory is first initialised.
# Creates the restricted application role. Its password is read from the Docker secret file by psql
# itself, so it never appears on a command line. Table-level grants are applied after migrations by
# `manage.py apply_db_grants`, because the tables do not exist yet.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set app_password `cat /run/secrets/db_app_password`
CREATE ROLE casevault_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO casevault_app;
SQL
