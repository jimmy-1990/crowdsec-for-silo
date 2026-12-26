#!/bin/sh
# Gets the newest version and applies it. Blocking stays on or off, as it was.
set -eu
cd "$(dirname "$0")"

usage() {
  cat <<'E'
Usage: ./update.sh [--no-pull]

  --no-pull  Download nothing, only apply the files in this folder.
E
}

die() { echo "$*" >&2; exit 1; }

pull=yes
case "${1-}" in
  '') ;;
  --no-pull) pull=no ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

[ -e .env ] || die "This isn't set up yet. Run ./setup.sh first."
if [ "$pull" = yes ]; then
  [ -e .git ] || die "This folder didn't come from 'git clone', so it can't download updates. Copy the new
files here, then run: ./update.sh --no-pull"
  git pull --ff-only || die "Couldn't get the new version, see above. Nothing was changed."
  exec ./update.sh --no-pull # the new version of this script
fi

bouncer=$(docker compose --profile enforce ps -aq bouncer)
state=
[ -z "$bouncer" ] || state=$(docker inspect --type container --format '{{.State.Status}}' "$bouncer")
docker compose up -d --build
docker compose restart crowdsec # it only reads its rules when it starts
case "$state" in
  ''|created|exited) ;;
  *) docker compose --profile enforce up -d --build ;;
esac

echo "Waiting for CrowdSec..."
tries=0
until ./check.sh >/dev/null 2>&1; do
  tries=$((tries + 1))
  [ "$tries" -lt 20 ] || break
  sleep 2
done
./check.sh
