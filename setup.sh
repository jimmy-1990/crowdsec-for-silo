#!/bin/sh
# Creates .env with a random bouncer key. Never overwrites an existing .env.
set -eu
cd "$(dirname "$0")"
[ -e .env ] && { echo ".env already exists, leaving it alone"; exit 0; }
umask 077
key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
sed "s/^BOUNCER_KEY=$/BOUNCER_KEY=$key/" .env.example > .env
echo "Wrote .env. Check SILO_CONTAINER, then: docker compose up -d"
