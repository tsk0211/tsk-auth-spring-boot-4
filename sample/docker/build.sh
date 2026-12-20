#!/bin/sh
set -e

# Run from wherever it's invoked — always resolve to this script's own directory
# (sample/docker), since docker-compose.yml, docker-compose.nginx.yml, and .env all live here.
cd "$(dirname "$0")"

# Pass --no-cache to force a full rebuild with no layer reuse — use this whenever you're not
# sure a source change actually made it into the image (e.g. after editing a library module).
NO_CACHE=""
for arg in "$@"; do
    if [ "$arg" = "--no-cache" ]; then
        NO_CACHE="--no-cache"
    fi
done

# tsk-auth-base must exist before backend and gateway can reference it
echo "Building tsk-auth-base..."
docker compose build $NO_CACHE tsk-auth-base

echo "Building remaining services..."
docker compose build $NO_CACHE backend gateway agent-service frontend

echo ""
echo "Done. Choose a mode to run:"
echo ""
echo "  Gateway mode (Spring Cloud Gateway — JWT validated at edge):"
echo "    docker compose --env-file .env up -d"
echo ""
echo "  Nginx mode (plain ingress — JWT validated per-service):"
echo "    docker compose -f docker-compose.yml -f docker-compose.nginx.yml --env-file .env up -d"
