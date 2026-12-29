#!/bin/sh
# Starts the bouncer. Next to Silo, it follows a switch on the Silo plugin's page: the
# helper writes "on" or "off" to /settings/blocking. Without that file, it's on.
# While it's on, this also blocks the blocklists from that page, see blocklist.sh.
# On or off, it lists this machine's open ports for that page, see ports.sh, and whom the firewall
# turned away, see blocked.sh.
# On a proxy, it's always on, and lists.sh gets the blocklists.
set -eu
switch=/settings/blocking
state=/settings/bouncer # what it is now, or no file if this isn't running
lists=/settings/blocklist
applied=/settings/blocklist-applied # the first line of the one that's blocked now, or no file
loaded=unknown # there can be one left over from a crash
loading= # the process that does it. Millions of addresses take a minute.
retry= # when to try again after a problem
ports=/settings/ports
blocked=/settings/blocked
listed=0 # when these two were listed
pid=

start() {
  nft -f /etc/bans.nft
  /usr/local/bin/crowdsec-firewall-bouncer -c /etc/bouncer.yaml &
  pid=$!
}

stop() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    pid=
  fi
  # The bouncer only fills these and doesn't remove them.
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

stop_loading() {
  [ -n "$loading" ] || return 0
  kill "$loading" 2>/dev/null || true
  wait "$loading" || true
  loading=
}

update_lists() {
  current=$(current_lists)
  if [ "$current" != "$loaded" ] || { [ -n "$retry" ] && [ "$(date +%s)" -ge "$retry" ]; }; then
    stop_loading
    loaded=$current retry=
    if [ -z "$current" ]; then
      rm -f "$applied"
      /blocklist.sh unload || echo "The blocklists couldn't be removed" >&2
    else
      /blocklist.sh load &
      loading=$!
    fi
  elif [ -n "$loading" ] && ! kill -0 "$loading" 2>/dev/null; then
    if wait "$loading"; then
      echo "$loaded" > "$applied"
      echo "Loaded the blocklists"
    else
      echo "The blocklists couldn't be loaded. The next try is in an hour." >&2
      retry=$(($(date +%s) + 3600))
    fi
    loading=
  fi
}

list_all() {
  [ $(($(date +%s) - listed)) -ge 60 ] || return 0
  listed=$(date +%s)
  /ports.sh || echo "The open ports couldn't be listed" >&2
  { /blocked.sh > "$blocked.new" && mv "$blocked.new" "$blocked"; } || echo "Who was blocked couldn't be listed" >&2
}

if [ ! -d /settings ]; then # on a proxy
  if [ -z "${LISTS_PORT-}" ]; then # started with a command from before v0.8.0
    nft -f /etc/bans.nft
    exec /usr/local/bin/crowdsec-firewall-bouncer -c /etc/bouncer.yaml
  fi
  trap 'stop_loading; stop; exit 0' TERM INT
  start
  /lists.sh &
  loading=$!
  while kill -0 "$pid" 2>/dev/null && kill -0 "$loading" 2>/dev/null; do
    sleep 2 &
    wait $! || true
  done
  exit 1 # Docker starts it again
fi

trap 'rm -f "$state" "$applied" "$ports" "$blocked"; stop_loading; stop; /blocklist.sh unload; exit 0' TERM INT
rm -f "$state" "$applied" "$ports" "$blocked" # left over from a crash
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
  list_all
  sleep 2 &
  wait $! || true
done
