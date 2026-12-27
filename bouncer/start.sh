#!/bin/sh
# Starts the bouncer. Next to Silo, it follows a switch on the Silo plugin's page: the
# helper writes "on" or "off" to /settings/blocking. Without that file, it's on.
# While it's on, this also blocks the blocklists from that page, see blocklist.sh.
# On or off, it lists this machine's open ports for that page, see ports.sh.
set -eu
switch=/settings/blocking
state=/settings/bouncer # what it is now, or no file if this isn't running
lists=/settings/blocklist
applied=/settings/blocklist-applied # the first line of the one that's blocked now, or no file
loaded=unknown # there can be one left over from a crash
ports=/settings/ports
listed=0 # when the ports were listed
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

# The helper renews the file's date all the time. If it's gone, nobody updates the lists, and
# old ones block people who got one of these addresses since.
current_lists() {
  [ "$now" = on ] || return 0
  changed=$(stat -c %Y "$lists" 2>/dev/null) || return 0
  [ $(($(date +%s) - changed)) -gt 172800 ] || head -n 1 "$lists"
}

update_lists() {
  current=$(current_lists)
  [ "$current" != "$loaded" ] || return 0
  loaded=$current
  if [ -z "$current" ]; then
    rm -f "$applied"
    /blocklist.sh unload || echo "The blocklists couldn't be removed" >&2
  elif /blocklist.sh load; then
    echo "$current" > "$applied"
    echo "Loaded the blocklists"
  else
    echo "The blocklists couldn't be loaded" >&2
  fi
}

list_ports() {
  [ $(($(date +%s) - listed)) -ge 60 ] || return 0
  listed=$(date +%s)
  /ports.sh || echo "The open ports couldn't be listed" >&2
}

if [ ! -d /settings ]; then # on a proxy
  nft -f /etc/ipv6.nft
  exec /usr/local/bin/crowdsec-firewall-bouncer -c /etc/bouncer.yaml
fi

trap 'rm -f "$state" "$applied" "$ports"; stop; /blocklist.sh unload; exit 0' TERM INT
rm -f "$state" "$applied" "$ports" # left over from a crash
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
  update_lists
  list_ports
  sleep 2 &
  wait $! || true
done
