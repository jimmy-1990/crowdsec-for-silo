#!/bin/sh
# Starts the bouncer. Next to Silo, it follows a switch on the Silo plugin's page: the
# helper writes "on" or "off" to /settings/blocking. Without that file, it's on.
set -eu
switch=/settings/blocking
state=/settings/bouncer # what it is now, or no file if this isn't running
pid=

start() {
  nft -f /etc/ipv6.nft
  /usr/local/bin/crowdsec-firewall-bouncer -c /etc/bouncer.yaml &
  pid=$!
}

# The bouncer removes its own table when it stops. This also covers one that crashed.
stop() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    pid=
  fi
  for table in "ip crowdsec-silo" "ip6 crowdsec6-silo"; do
    # shellcheck disable=SC2086 # two arguments
    nft delete table $table 2>/dev/null || true
  done
}

if [ ! -d /settings ]; then # on a proxy
  nft -f /etc/ipv6.nft
  exec /usr/local/bin/crowdsec-firewall-bouncer -c /etc/bouncer.yaml
fi

trap 'rm -f "$state"; stop; exit 0' TERM INT
rm -f "$state" # left over from a crash
now=
while :; do
  want=on
  [ "$(cat "$switch" 2>/dev/null)" != off ] || want=off
  if [ "$want" != "$now" ]; then
    if [ "$want" = on ]; then start; else stop; fi
    now=$want
    echo "Blocking is $now"
    echo "$now" > "$state"
  elif [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
    rm -f "$state"
    exit 1 # Docker starts it again
  fi
  sleep 2 &
  wait $! || true
done
