#!/usr/bin/env bash
# Create deploy/.env with new secrets if it does not exist, then start OpenShield.
#   ./deploy/install.sh                          this computer only, http://localhost
#   ./deploy/install.sh openshield.example.com   public hostname with automatic HTTPS
set -euo pipefail
cd "$(dirname "$0")"

if ! docker compose version >/dev/null 2>&1; then
  echo "Install Docker with the Compose plugin first: https://docs.docker.com/engine/install/" >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running, or this user may not use it." >&2
  exit 1
fi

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

if ! grep -Eq '^OPENSHIELD_AUTHORIZED_(SUBSCRIPTIONS|ACCOUNTS)=.+' .env; then
  echo "List at least one account in deploy/.env: OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS or OPENSHIELD_AUTHORIZED_ACCOUNTS." >&2
  exit 1
fi

if ! docker compose -f compose.yml up --detach --build --wait; then
  echo "OpenShield did not start. The reason is in: docker compose -f deploy/compose.yml logs api" >&2
  exit 1
fi
echo
echo "Checking access to your cloud accounts:"
docker compose -f compose.yml exec -T worker python -m openshield.check ||
  echo "Fix the accounts marked FAIL in deploy/.env, then run this again. See docs/multicloud.md."
echo
echo "OpenShield is running at $(grep '^SITE_ADDRESS=' .env | cut -d= -f2-)"
echo "Get a sign-in token:"
echo "  docker compose -f deploy/compose.yml exec api python -m api.token --name \"Your name\" --role admin"
