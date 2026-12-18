#!/bin/bash
set -euo pipefail

# Default to production so gunicorn-based deployments fail closed on a missing
# or insecure JWT_SECRET. Override with OPENSHIELD_ENV=development only for
# local/demo runs launched via this script.
export OPENSHIELD_ENV="${OPENSHIELD_ENV:-production}"

echo "=== OpenShield startup ==="
echo "Applying database migrations..."
alembic upgrade head

echo "Startup complete. Starting Gunicorn web server..."
# NOTE: The scan worker is intentionally NOT started here. It runs as a
# separate Render background worker service (see render.yaml:
# openshield-worker / openshield-worker-staging, start command
# `python -m scanner.worker`). Keeping the worker out of the web container
# means restarting or scaling the web service does not kill the worker
# process; the standalone worker recovers stale scans on its own. Do not
# reintroduce a background worker subshell here.

# gthread, not sync: a streaming chat reply holds its connection open for the
# whole answer, and a sync worker serves one request at a time (and can be
# killed by --timeout mid-stream). Each worker runs 4 threads against its own
# per-process DB pool (DB_POOL_MAX_CONN=10). Chat streams are capped per process
# (OPENSHIELD_CHAT_MAX_STREAMS, default 2) so they cannot occupy every thread.
exec gunicorn --bind=0.0.0.0:$PORT --timeout 120 --worker-class gthread --workers 2 --threads 4 api.app:application
