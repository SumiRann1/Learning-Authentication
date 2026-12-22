#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=runtime_password="$RUNTIME_DB_PASSWORD" <<'SQL'
CREATE ROLE notes_runtime LOGIN PASSWORD :'runtime_password';
GRANT CONNECT ON DATABASE current_database() TO notes_runtime;
GRANT USAGE ON SCHEMA public TO notes_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO notes_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO notes_runtime;
SQL
