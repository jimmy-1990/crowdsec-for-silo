#!/bin/sh
# Blocks the blocklists from the Silo plugin's page at a reverse proxy on another machine. Asks
# Silo's machine for them every minute. Runs until it's stopped, and then nothing on them is
# blocked any more. start.sh runs this in the bouncer's container. Without Docker, see
# docs/proxy.md. It also tells Silo's machine whom the firewall here turned away, for that page.
# Needs blocklist.sh and blocked.sh next to it, nftables, curl, and these settings from the command
# that setup.sh --proxy prints: LAPI_ADDRESS, LISTS_PORT and BOUNCER_KEY.
set -eu
umask 077
export LISTS_FOLDER="${LISTS_FOLDER:-/lists}" # blocklist.sh uses it too
list=$LISTS_FOLDER/blocklist
new=$LISTS_FOLDER/new
answer=$LISTS_FOLDER/answer
blocklist=$(dirname "$0")/blocklist.sh
turned_away=$(dirname "$0")/blocked.sh
blocked=unknown # the version in the firewall, or nothing. There can be one left over from a crash.
tried= # the last version that this tried to load
retry=0 # when to try that one again after a problem
said=
child=

# What takes long runs in the background, so that this can still be stopped.
finish() { wait "$child" && status=0 || status=$?; child=; return "$status"; }

# Says it once, not every minute.
say() {
  [ "$1" = "$said" ] || [ -z "$1" ] || echo "$1" >&2
  said=$1
}

version() { head -n 1 "$1" 2>/dev/null | sed -n 's/^# \([0-9a-f]\{64\}\)$/\1/p'; }

ask() {
  # The key comes from the input, because everyone on this machine can see the arguments.
  curl -s --noproxy '*' --connect-timeout 10 --max-time 900 -o "$new" -w '%{http_code}' \
    -H "If-None-Match: \"$(version "$list")\"" -H "Blocked: $blocked" -H @- \
    "http://$LAPI_ADDRESS:$LISTS_PORT/blocklist" > "$answer" <<E2 &
Authorization: Bearer $BOUNCER_KEY
E2
  child=$!
  finish || echo failed > "$answer"
  case "$(cat "$answer")" in
    200) if [ -n "$(version "$new")" ]; then mv "$new" "$list"; fi; say "" ;;
    304) touch "$list"; say "" ;;
    204) rm -f "$list"; say "" ;; # there are none
    401)
      rm -f "$list"
      say "Silo's machine doesn't accept this proxy's key for the blocklists. If you just set it up, that takes up to 2 minutes. Otherwise run ./setup.sh --proxy there again, and the command that it prints here." ;;
    *) say "Couldn't get the blocklists from $LAPI_ADDRESS, port $LISTS_PORT. The next try is in a minute. Until it works, the ones from before are used for up to 2 days." ;;
  esac
  rm -f "$new"
}

# Tells Silo's machine who was blocked here. If it's older than v0.10.0, it doesn't want to know.
report() {
  case "$(cat "$answer")" in 200|204|304) ;; *) return 0 ;; esac
  [ -x "$turned_away" ] || return 0 # it's missing if only the other files were updated
  "$turned_away" > "$new" || return 0
  curl -s --noproxy '*' --connect-timeout 10 --max-time 30 -o /dev/null -H "Content-Type: text/plain" \
    -H @- --data-binary "@$new" "http://$LAPI_ADDRESS:$LISTS_PORT/blocked" <<E2 &
Authorization: Bearer $BOUNCER_KEY
E2
  child=$!
  finish || true
  rm -f "$new"
}

# The version that should be blocked. Every answer renews the file's date. After 2 days without
# one, old lists would block people who got one of these addresses since.
wanted() {
  changed=$(stat -c %Y "$list" 2>/dev/null) || return 0
  [ $(($(date +%s) - changed)) -gt 172800 ] || version "$list"
}

update() {
  # Something else can empty the firewall, such as a restart of nftables.
  case "$blocked" in
    ''|unknown) ;;
    *) nft list tables inet | grep -q '^table inet silo-blocklists-' || { blocked=unknown; tried=; } ;;
  esac
  want=$(wanted)
  if [ "$want" = "$blocked" ]; then
    return 0
  elif [ -z "$want" ]; then
    "$blocklist" unload || { echo "The blocklists couldn't be removed" >&2; return 0; }
    blocked= tried=
  elif [ "$want" != "$tried" ] || [ "$(date +%s)" -ge "$retry" ]; then
    tried=$want
    "$blocklist" load &
    child=$!
    if finish; then
      blocked=$want
      echo "Loaded the blocklists"
    else
      retry=$(($(date +%s) + 3600))
      case "$(cat "$LISTS_FOLDER/blocklist-failed" 2>/dev/null)" in
        memory*) echo "There isn't enough free memory for the newest blocklists. The next try is in an hour." >&2 ;;
        *) echo "The blocklists couldn't be loaded. The next try is in an hour." >&2 ;;
      esac
    fi
  fi
}

mkdir -p "$LISTS_FOLDER"
trap '[ -z "$child" ] || { kill "$child" 2>/dev/null || true; wait "$child" || true; }
  "$blocklist" unload; exit 0' TERM INT
while :; do
  ask
  report
  update
  sleep "${LISTS_EVERY:-60}" &
  child=$!
  finish || true
done
