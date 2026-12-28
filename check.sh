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
# Is this time less than 5 minutes ago? Bouncers ask for bans every 10 seconds.
recent() {
  case "$1" in [0-9]*) [ $(($(date +%s) - $(epoch "$1"))) -lt 300 ] ;; *) return 1 ;; esac
}

check_silo() {
  [ -r .env ] || stop "Can't read .env. Run ./setup.sh first, or run this as the user who did."
  silo=$(sed -n 's/^SILO_CONTAINER=//p' .env | tail -n 1 | tr -d "\"'\r")
  [ -n "$silo" ] || stop "SILO_CONTAINER is empty in .env. Set it to your Silo container's name."
  docker ps -q >/dev/null || stop "Can't use Docker. Is it running, and are you allowed to use it?"
  silo_state=$(state "$silo") ||
    stop "There is no container named '$silo'. To watch another one: ./setup.sh --container NAME"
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
  api=$(docker compose port crowdsec 8080)
  case "$api" in
    127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) ;; # VPNs such as Tailscale
    \[f[cd]*|\[::1\]*) ;;
    *) warn "CrowdSec's API is open on $api, which isn't a private address. Set LAPI_ADDRESS in .env to 127.0.0.1 or this machine's private address, then: docker compose up -d" ;;
  esac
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

# Silo's lines about sign-ins: requests to its own sign-in, and refused passwords, also from
# apps that sign in the Jellyfin or Audiobookshelf way. Older versions don't write the second one.
sign_ins() {
  docker logs --since "$since" "$silo" 2>&1 |
    grep -E '/auth/login|(msg=|"msg": *)"password sign-in refused"'
}

# Runs Silo's latest sign-in lines through the real parser. This raises no alerts.
check_parsing() {
  requests=$(docker logs --since "$since" "$silo" 2>&1 | grep -c 'apiv2 request')
  lines=$(sign_ins | tail -n 50 | sort -u)
  if [ -z "$lines" ]; then
    if [ "$requests" -eq 0 ]; then
      warn "Silo logged no requests in the last $since. If anyone used Silo in that time, its log settings are hiding them and nothing can be detected: the log level must be info or debug, and the quiet list must not include 'apiv2', 'apiv2 request' or 'password sign-in refused'."
    else
      note "No sign-ins in the last $since, so parsing wasn't checked. Sign in with a wrong password, then run this again"
    fi
    return
  fi
  want=$(printf '%s\n' "$lines" | grep -c '')
  result=$(printf '%s\n' "$lines" | crowdsec sh /silo/problems.sh explain 2>&1 | awk '
    # The status of this sign-in, going by the raw line. Quoted text can come from the client.
    function answer(raw) {
      if (raw ~ /^\{/) { if (!match(raw, /[{,] *"status": *"?[0-9]+/)) return 0 }
      else { gsub(/"([^"\\]|\\.)*"/, "", raw); if (!match(raw, / status=[0-9]+/)) return 0 }
      raw = substr(raw, RSTART, RLENGTH); sub(/.*[^0-9]/, "", raw)
      return raw
    }
    function finish(code) {
      if (raw == "") return
      total++
      if (raw ~ /^(time=[^ ]+ level=[A-Z]+ msg=|\{.*"msg": *)"password sign-in refused"/) {
        refused++
        good = address && type ~ /^silo_auth_(fail|other)$/
      } else {
        code = answer(raw)
        if (code == 401) wrong++
        good = status && address && (code !~ /^4(01|29)$/ || type ~ /^silo_auth_(fail|repeat)$/)
      }
      if (!good) { bad++; example = raw }
    }
    /^line: / { finish(); raw = substr($0, 7); status = address = type = 0; next }
    /^[^a-z]*(create|update) evt\.Parsed\.status : [0-9]/ { status = 1 }
    /^[^a-z]*(create|update) evt\.Meta\.source_ip : [0-9A-Fa-f:]/ { address = 1 }
    /^[^a-z]*(create|update) evt\.Meta\.log_type : / { type = $NF }
    END { finish(); print total + 0, bad + 0; print example; print (wrong && !refused) ? "old" : "" }')
  counts=$(printf '%s\n' "$result" | head -n 1)
  bad=${counts#* }
  if [ "${counts% *}" -ne "$want" ]; then
    fail "Couldn't run Silo's sign-in lines through CrowdSec's parser."
  elif [ "$bad" -gt 0 ]; then
    fail "CrowdSec doesn't understand $bad of the last $want sign-in lines, so it can miss password guessing. Silo's log format may have changed. Example (remove addresses before sharing it):"
    printf '%s\n' "$result" | sed -n '2s/^/      /p'
  else
    ok "CrowdSec understands Silo's sign-in lines (checked $want from the last $since)"
    [ "$(printf '%s\n' "$result" | sed -n 3p)" != old ] ||
      note "Password guessing through apps that sign in the Jellyfin or Audiobookshelf way isn't noticed, because Silo doesn't log it. Update Silo. If it's up to date, take 'password sign-in refused' off the quiet list in its log settings"
  fi
}

# Docker passes some visitors on from its own address, which hides who they are.
check_addresses() {
  for gateway in $(docker inspect --format \
    '{{range .NetworkSettings.Networks}}{{.Gateway}} {{.IPv6Gateway}} {{end}}' "$silo"); do
    if sign_ins |
      grep -qE "client_ip(=|\": *\")$(printf '%s' "$gateway" | sed 's/\./\\./g')(\"| |\$)"; then
      warn "Some sign-ins in the last $since show Docker's own address ($gateway) instead of the visitor's. Unless that was someone on this machine, guessing that way isn't detected. See docs/details.md#real-addresses"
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
  note "Silo's Docker network has no IPv6, so it can't see the real address of anyone who connects directly over IPv6. See docs/details.md#real-addresses"
}

# The things that only CrowdSec's container can tell. The Silo plugin's page shows them too.
check_rules() {
  if ! found=$(crowdsec sh /silo/problems.sh now 2>/dev/null </dev/null); then
    fail "Couldn't test whether CrowdSec would ban someone. Apply the newest setup: docker compose up -d"
    return
  fi
  [ -n "$found" ] || ok "CrowdSec would ban a stranger who guesses passwords"
  while read -r code detail; do
    case "$code" in
      '') ;;
      rules-changed) fail "CrowdSec's copy of the rule $detail is missing or was changed, so it may not ban anyone who guesses passwords. To put it back: docker compose restart crowdsec" ;;
      nobody-banned) fail "An exception covers strangers too, so CrowdSec wouldn't ban someone who guesses passwords. Look for a very big range, such as 0.0.0.0/0, in crowdsec/parsers/silo-allowlist.yaml and in any exception that you added to CrowdSec yourself. Remove it, then: docker compose restart crowdsec" ;;
      not-counted) fail "In a test with made-up lines, CrowdSec didn't count wrong passwords, so it wouldn't ban anyone. If you added something to CrowdSec's own settings, remove it. Otherwise: ./update.sh" ;;
      not-tried) warn "CrowdSec couldn't test whether someone who guesses passwords would get banned. Look at: docker compose logs crowdsec" ;;
      own-profiles) warn "CrowdSec has its own settings in $detail, which aren't from crowdsec-for-silo. Because of them, the ban length from the plugin's page isn't used" ;;
      own-config) warn "CrowdSec has its own settings in $detail, which aren't from crowdsec-for-silo. Because of them, it may forget earlier bans after 7 days, and longer bans for whoever comes back may not work" ;;
      *) warn "CrowdSec's container found a problem: $code $detail" ;;
    esac
  done <<E
$found
E
}

# Would CrowdSec ignore failed sign-ins from this address? Raises no alerts. The second part is
# for the addresses that were added on the plugin's page.
never_banned() {
  echo "time=$(date -u +%Y-%m-%dT%H:%M:%S.000Z) level=INFO msg=\"apiv2 request\" component=apiv2" \
    "request_id=0 api_major=2 operation_id=login method=POST path_pattern=/api/v2/auth/login" \
    "status=401 status_class=4xx error_code=none auth_class=public duration_ms=1 body_bytes=1" \
    "client_ip=$1" | crowdsec sh /silo/problems.sh explain 2>&1 | grep -q 'ignored by whitelist' ||
    crowdsec cscli allowlists check "$1" 2>/dev/null </dev/null | grep -q 'is allowlisted'
}

# Bouncers on other machines. A key used from a second address is listed as name@address.
# silo-plugin is left out: v0.1.0's plugin used it, and only while someone looked at its page.
check_proxies() {
  tab=$(printf '\t')
  # shellcheck disable=SC2016 # expanded inside the container
  proxies=$(crowdsec sh -c 'cscli bouncers list -o json | yq -p json -o tsv \
      "[.[] | select(.name | test(\"^silo(-plugin)?(@|$)\") | not) | [.last_pull // \"-\", .name, .ip_address]]"' 2>/dev/null |
    LC_ALL=C sort | awk -F '\t' '{ sub(/@.*/, "", $2); last[$2] = $1 "\t" $2 "\t" $3 } END { for (n in last) print last[n] }')
  proxy_ok=no
  while IFS=$tab read -r pulled name address; do
    [ -n "$name" ] || continue
    if ! recent "$pulled"; then
      [ "$pulled" = - ] && when="has never connected" || when="stopped asking for bans at $pulled"
      fail "Bouncer '$name' $when, so nothing is blocked there. On that machine, look at: docker logs crowdsec-for-silo-proxy. If you don't use it any more: docker compose exec crowdsec cscli bouncers delete '$name'"
      continue
    fi
    # setup.sh put the address into the name. A proxy that comes through the relay has another one here.
    case "${name#proxy-}" in "$name"|''|*[!0-9.]*) ;; *) address=${name#proxy-} ;; esac
    ok "Bouncer '$name' at $address is getting bans from CrowdSec"
    proxy_ok=yes
    never_banned "$address" ||
      warn "The proxy's address, $address, could get banned, which would cut off everyone who comes through it. To prevent that: ./setup.sh --proxy $address"
  done <<E
$proxies
E
}

# For proxies on more than one network, or on a VPN.
check_relay() {
  case ",$(sed -n 's/^COMPOSE_PROFILES=//p' .env | tail -n 1 | tr -d "\"'\r")," in *,relay,*) ;; *) return ;; esac
  relay=$(docker compose ps -aq relay)
  relay_state=
  [ -z "$relay" ] || relay_state=$(state "$relay")
  [ "$relay_state" = running ] ||
    fail "The relay for your proxies is ${relay_state:-missing}, so some of them can't get bans. Start it: docker compose up -d"
  for address in $(sed -n 's/^PROXY_ADDRESSES=//p' .env | tail -n 1 | tr -d "\"'\r" | tr , ' '); do
    ip -4 -o addr 2>/dev/null | grep -qF " $address/" ||
      warn "This machine doesn't have the address $address right now, so proxies can't reach it there. If that's from a VPN, check that it's connected. If you don't need it any more, remove it from PROXY_ADDRESSES in .env, then: docker compose up -d"
  done
}

# Only if the Silo plugin was set up.
check_helper() {
  case ",$(sed -n 's/^COMPOSE_PROFILES=//p' .env | tail -n 1 | tr -d "\"'\r")," in *,plugin,*) ;; *) return ;; esac
  if docker compose exec -T helper wget -q -T 5 -O /dev/null http://127.0.0.1:8080/health >/dev/null 2>&1; then
    ok "The Silo plugin's helper is running"
  else
    fail "The Silo plugin's helper isn't answering, so its page can't show anything. If it just started, try again in a minute. Otherwise look at: docker compose logs helper"
  fi
}

check_blocking() {
  proxied="visitors who come through a reverse proxy on another machine, or a tunnel such as Cloudflare Tunnel. They are still detected, but have to be blocked at the proxy"
  bouncer=$(docker compose --profile enforce ps -aq bouncer)
  bouncer_state=
  [ -z "$bouncer" ] || bouncer_state=$(state "$bouncer")
  # The Silo plugin can switch blocking off while the bouncer keeps running.
  [ "$bouncer_state" != running ] || [ "$(crowdsec cat /settings/blocking 2>/dev/null)" != off ] || bouncer_state=off
  case "$bouncer_state" in
    running) ;;
    ''|created|exited|off)
      note "Blocking is off on this machine. To turn it on: ./setup.sh --block"
      [ "$proxy_ok" = yes ] || note "Blocking here can't stop $proxied"
      return ;;
    *) fail "The bouncer is $bouncer_state, so nothing is blocked. Look at: docker compose logs bouncer"; return ;;
  esac
  # shellcheck disable=SC2016 # expanded inside the container
  pulled=$(crowdsec sh -c 'cscli bouncers list -o json |
    yq -p json "[.[] | select(.name | test(\"^silo(@|$)\")) | .last_pull // \"\"] | sort | .[-1]"' 2>/dev/null)
  if recent "$pulled"; then
    ok "Blocking is on, and the bouncer is getting bans from CrowdSec"
    [ "$proxy_ok" = yes ] || note "It can't stop $proxied"
    return
  fi
  fail "The bouncer is running but isn't getting bans from CrowdSec. If it just started, try again in a minute. Otherwise look at: docker compose logs bouncer"
}

check_silo
check_crowdsec
check_reading
check_parsing
check_addresses
check_rules
check_proxies
check_relay
check_blocking
check_helper
[ "$failed" = no ]
