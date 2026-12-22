#!/usr/bin/env bash
# Create deploy/.env with new secrets if it does not exist, then start OpenShield.
#   ./deploy/install.sh                          this computer only, http://localhost
#   ./deploy/install.sh openshield.example.com   public hostname with automatic HTTPS
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  host="${1:-}"
  secret() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
  umask 077
  {
    echo "# Created by install.sh. Keep this file private and back it up."
    if [ -n "$host" ]; then
      echo "SITE_ADDRESS=https://$host"
      echo "BIND_ADDRESS=0.0.0.0"
    else
      echo "SITE_ADDRESS=http://localhost"
      echo "BIND_ADDRESS=127.0.0.1"
    fi
    echo "POSTGRES_PASSWORD=$(secret)"
    echo "JWT_SECRET=$(secret)"
    echo
    sed '1,/^# --- copy below ---$/d' env.example
  } > .env
  echo "Created deploy/.env. Add your cloud details to it, then run this again."
  exit 0
fi

docker compose -f compose.yml up --detach --build --wait
echo
echo "OpenShield is running at $(grep '^SITE_ADDRESS=' .env | cut -d= -f2-)"
echo "Get a sign-in token:"
echo "  docker compose -f deploy/compose.yml exec api python -m api.token --name \"Your name\" --role admin"
