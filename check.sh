#!/bin/sh
# Checks that CrowdSec is really watching Silo. Changes nothing.
set -uf
cd "$(dirname "$0")" || exit 1

usage() {
  cat <<'E'
Usage: ./check.sh [--since TIME] [--quiet]

  --since TIME  How far back to look for sign-ins, such as 90m or 72h. Default: 24h.
  --quiet       Print only warnings and problems, for cron.

Exits with 1 if something is broken.
E
}

since=24h quiet=no failed=no
while [ $# -gt 0 ]; do
  case "$1" in
    --since)
      case "${2-}" in
        ''|*[!0-9mh]*|[mh]*|*[mh]?*|*[0-9]) echo "--since needs a time such as 90m or 72h" >&2; exit 2 ;;
      esac
      since=$2; shift 2 ;;
    --quiet) quiet=yes; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

ok() { [ "$quiet" = yes ] || echo "OK    $*"; }
note() { [ "$quiet" = yes ] || echo "NOTE  $*"; }
warn() { echo "WARN  $*"; }
fail() { echo "FAIL  $*"; failed=yes; }
stop() { fail "$@"; exit 1; }
state() { docker inspect --type container --format '{{.State.Status}}' "$1" 2>/dev/null; }
crowdsec() { docker compose exec -T crowdsec "$@"; }
# Seconds since 1970 for a time such as 2026-01-02T03:04:05.678Z
epoch() { date -u -d "$(printf '%s' "$1" | cut -c1-19 | tr T ' ')" +%s; }

check_silo() {
  [ -r .env ] || stop "Can't read .env. Run ./setup.sh first, or run this as the user who did."
  silo=$(sed -n 's/^SILO_CONTAINER=//p' .env | tail -n 1 | tr -d "\"'\r")
  [ -n "$silo" ] || stop "SILO_CONTAINER is empty in .env. Set it to your Silo container's name."
  docker ps -q >/dev/null || stop "Can't use Docker. Is it running, and are you allowed to use it?"
  silo_state=$(state "$silo") ||
    stop "There is no container named '$silo'. Fix SILO_CONTAINER in .env, then: docker compose up -d"
  [ "$silo_state" = running ] || stop "The Silo container '$silo' is $silo_state, not running."
  docker logs --tail 1 "$silo" >/dev/null 2>&1 ||
    stop "Docker can't read the log of '$silo'. Its logging driver may not support that."
  ok "Silo container '$silo' is running"
}

check_crowdsec() {
  id=$(docker compose ps -aq crowdsec) || stop "Docker Compose couldn't read the setup, see above."
  [ -n "$id" ] || stop "CrowdSec isn't running. Start it: docker compose up -d"
  crowdsec_state=$(state "$id")
  [ "$crowdsec_state" = running ] ||
    stop "CrowdSec is $crowdsec_state, not running. Look at: docker compose logs crowdsec"
  crowdsec cscli lapi status >/dev/null 2>&1 ||
    stop "CrowdSec isn't answering. If it just started, try again in a minute. Otherwise look at: docker compose logs crowdsec"
  watching=$(crowdsec printenv SILO_CONTAINER | tr -d '\r')
  [ "$watching" = "$silo" ] ||
    stop "CrowdSec is still set to watch '$watching', not '$silo'. Apply .env: docker compose up -d"
  ok "CrowdSec is running"
}

check_reading() {
  # The count below never goes down, so it can't show that reading has stopped since.
  if ! crowdsec wget -q -T 5 -O /dev/null http://socket-proxy:2375/_ping 2>/dev/null; then
    fail "CrowdSec can't reach the socket proxy, so it can't read Silo's log. Start it: docker compose up -d"
    return
  fi
  # shellcheck disable=SC2016 # expanded inside the container
  reads=$(docker compose exec -T -e NAME="docker:$silo" crowdsec sh -c \
    'cscli metrics show acquisition -o json | yq -p json ".acquisition[strenv(NAME)].reads // 0"' 2>/dev/null)
  case "$reads" in ''|*[!0-9]*) fail "Couldn't ask CrowdSec what it has read."; return ;; esac
  if [ "$reads" -gt 0 ]; then
    ok "CrowdSec is reading Silo's log ($reads lines since it started)"
    return
  fi
  # Lines from the first seconds don't count, CrowdSec was still starting.
  started=$(epoch "$(docker inspect --format '{{.State.StartedAt}}' "$id")")
  if [ -n "$(docker logs --since "$((started + 60))" --tail 1 "$silo" 2>&1)" ]; then
    fail "Silo is writing log lines, but CrowdSec hasn't read any. Look at: docker compose logs crowdsec socket-proxy"
  else
    note "Silo hasn't logged anything since CrowdSec started, so there was nothing to read yet"
  fi
}

# Runs Silo's latest sign-in lines through the real parser. This raises no alerts.
check_parsing() {
  requests=$(docker logs --since "$since" "$silo" 2>&1 | grep -c 'apiv2 request')
  lines=$(docker logs --since "$since" "$silo" 2>&1 | grep '/auth/login' | tail -n 50 | sort -u)
  if [ -z "$lines" ]; then
    if [ "$requests" -eq 0 ]; then
      warn "Silo logged no requests in the last $since. If anyone used Silo in that time, its log settings are hiding them and nothing can be detected: the log level must be info or debug, and the quiet list must not include 'apiv2' or 'apiv2 request'."
    else
      note "No sign-ins in the last $since, so parsing wasn't checked. Sign in with a wrong password, then run this again"
    fi
    return
  fi
  want=$(printf '%s\n' "$lines" | grep -c '')
  result=$(printf '%s\n' "$lines" | crowdsec cscli explain -v -f - --type silo 2>&1 | awk '
    # Was this sign-in rejected, going by the raw line? Quoted text can come from the client.
    function rejected(raw) {
      if (raw ~ /^\{/) return raw ~ /[{,] *"status": *"?4(01|29)"?[,}]/
      gsub(/"([^"\\]|\\.)*"/, "", raw)
      return raw ~ / status=4(01|29)( |$)/
    }
    function finish() {
      if (raw == "") return
      total++
      if (!status || !address || (rejected(raw) && !failure)) { bad++; example = raw }
    }
    /^line: / { finish(); raw = substr($0, 7); status = address = failure = 0; next }
    /^[^a-z]*(create|update) evt\.Parsed\.status : [0-9]/ { status = 1 }
    /^[^a-z]*(create|update) evt\.Meta\.source_ip : [0-9A-Fa-f:]/ { address = 1 }
    /^[^a-z]*(create|update) evt\.Meta\.log_type : silo_auth_fail/ { failure = 1 }
    END { finish(); print total + 0, bad + 0; print example }')
  counts=$(printf '%s\n' "$result" | head -n 1)
  bad=${counts#* }
  if [ "${counts% *}" -ne "$want" ]; then
    fail "Couldn't run Silo's sign-in lines through CrowdSec's parser."
  elif [ "$bad" -gt 0 ]; then
    fail "CrowdSec doesn't understand $bad of the last $want sign-in lines, so it can miss password guessing. Silo's log format may have changed. Example (remove addresses before sharing it):"
    printf '%s\n' "$result" | sed -n '2s/^/      /p'
  else
    ok "CrowdSec understands Silo's sign-in lines (checked $want from the last $since)"
  fi
}

# Docker passes some visitors on from its own address, which hides who they are.
check_addresses() {
  for gateway in $(docker inspect --format \
    '{{range .NetworkSettings.Networks}}{{.Gateway}} {{.IPv6Gateway}} {{end}}' "$silo"); do
    if docker logs --since "$since" "$silo" 2>&1 | grep '/auth/login' |
      grep -qE "client_ip(=|\": *\")$(printf '%s' "$gateway" | sed 's/\./\\./g')(\"| |\$)"; then
      warn "Some sign-ins in the last $since show Docker's own address ($gateway) instead of the visitor's. Unless that was someone on this machine, guessing that way isn't detected. See 'Real addresses' in the README."
      return
    fi
  done
  # A public IPv6 address here, a port published over IPv6, but no IPv6 inside.
  grep -q '^[23]' /proc/net/if_inet6 2>/dev/null || return 0
  docker port "$silo" | grep -qF '[::]' || return 0
  for network in $(docker inspect --format \
    '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{end}}' "$silo"); do
    [ "$(docker network inspect --format '{{.EnableIPv6}}' "$network")" != true ] || return 0
  done
  note "Silo's Docker network has no IPv6, so it can't see the real address of anyone who connects directly over IPv6. See 'Real addresses' in the README"
}

check_blocking() {
  proxied="visitors who come through a reverse proxy on another machine, or a tunnel such as Cloudflare Tunnel. They are still detected, but have to be blocked at the proxy"
  bouncer=$(docker compose --profile enforce ps -aq bouncer)
  bouncer_state=
  [ -z "$bouncer" ] || bouncer_state=$(state "$bouncer")
  case "$bouncer_state" in
    running) ;;
    ''|created|exited)
      note "Blocking is off. To turn it on: docker compose --profile enforce up -d --build"
      note "Blocking here can't stop $proxied"
      return ;;
    *) fail "The bouncer is $bouncer_state, so nothing is blocked. Look at: docker compose logs bouncer"; return ;;
  esac
  # shellcheck disable=SC2016 # expanded inside the container
  pulled=$(crowdsec sh -c 'cscli bouncers list -o json |
    yq -p json "[.[] | select(.name | test(\"^silo\")) | .last_pull // \"\"] | sort | .[-1]"' 2>/dev/null)
  case "$pulled" in
    [0-9]*)
      if [ $(($(date +%s) - $(epoch "$pulled"))) -lt 300 ]; then
        ok "Blocking is on, and the bouncer is getting bans from CrowdSec"
        note "It can't stop $proxied"
        return
      fi ;;
  esac
  fail "The bouncer is running but isn't getting bans from CrowdSec. If it just started, try again in a minute. Otherwise look at: docker compose logs bouncer"
}

check_silo
check_crowdsec
check_reading
check_parsing
check_addresses
check_blocking
[ "$failed" = no ]
