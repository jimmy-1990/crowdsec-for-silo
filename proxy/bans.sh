#!/bin/sh
# Blocks everyone that CrowdSec next to Silo bans, at a reverse proxy without Docker. How to
# install it: docs/proxy.md. Needs config.yaml and bans.nft next to it, nftables, CrowdSec's
# firewall bouncer, and these settings: LAPI_ADDRESS, LAPI_PORT and BOUNCER_KEY.
# silo-bans.service runs this. Nobody is blocked any more when it stops.
set -eu
umask 077
folder=$(dirname "$0")
config=$RUNTIME_DIRECTORY/config.yaml

# Not in the service, because "systemctl disable --now" forgets what's in there before it stops it.
remove() {
  rm -f "$config"
  for table in "ip crowdsec-silo" "ip6 crowdsec6-silo"; do
    # shellcheck disable=SC2086 # two arguments
    nft delete table $table 2>/dev/null || true
  done
}

remove # there can be some left over from a crash
# The version in Debian and Ubuntu doesn't fill these in by itself. This comes from the input,
# because everyone on this machine can see the arguments.
sed -f /dev/stdin "$folder/config.yaml" > "$config" <<E2
s|\${LAPI_ADDRESS}|$LAPI_ADDRESS|
s|\${LAPI_PORT}|${LAPI_PORT:-8081}|
s|\${BOUNCER_KEY}|$BOUNCER_KEY|
E2
nft -f "$folder/bans.nft"
crowdsec-firewall-bouncer -c "$config" &
bouncer=$!
trap 'kill "$bouncer" 2>/dev/null || true; wait "$bouncer" || true; remove; exit 0' TERM INT
wait "$bouncer" && status=0 || status=$?
remove
exit "$status"
