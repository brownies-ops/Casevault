#!/usr/bin/env bash
# Creates secret files for the Docker stack (used by CI and Linux/macOS). Never overwrites existing files.
#   bash scripts/init_secrets.sh [directory]
set -euo pipefail
dir="${1:-secrets}"
mkdir -p "$dir"

make_secret() {  # name, generator command
  local path="$dir/$1"
  if [ -e "$path" ]; then echo "kept     $1 (already exists)"; return; fi
  eval "$2" > "$path"
  # Compose file-secrets keep host permissions; the unprivileged container user must be able to read them.
  # Acceptable for a demo/CI. Production should use an orchestrator's secret store (docs/operations.md).
  chmod 0644 "$path"
  echo "created  $1"
}

make_secret django_secret_key.txt "openssl rand -base64 48 | tr -d '\n' | tr '+/' '-_'"
make_secret evidence_key.txt      "openssl rand -base64 32 | tr -d '\n' | tr '+/' '-_'"
make_secret db_owner_password.txt "openssl rand -hex 24 | tr -d '\n'"
make_secret db_app_password.txt   "openssl rand -hex 24 | tr -d '\n'"
