#!/bin/sh
# Sets everything up: finds Silo, starts CrowdSec, tries it with a real sign-in, and turns
# on blocking if you want it. Safe to run again: it keeps what's in .env and the allowlist,
# and only adds what you ask for.
set -euf
cd "$(dirname "$0")"
allowlist=crowdsec/parsers/silo-allowlist.yaml

usage() {
  cat <<'E'
Usage: ./setup.sh [--container NAME] [--allow ADDRESS]... [--block] [--plugin]
                  [--changes yes|no] [--no-plugin] [--proxy ADDRESS]
                  [--no-sharing] [--no-input]

  --container NAME  Silo's container name. Found automatically if left out.
  --allow ADDRESS   Never ban this address or range. Can be repeated.
                    An IPv6 address counts as its whole /64.
  --block           Turn on blocking at this machine's firewall.
  --plugin          Print a connection code for the Silo plugin. After an earlier
                    setup, only do that. The code stays the same.
  --changes yes|no  Whether Silo's admins can make changes in the plugin, such as who is
                    banned, or only see things. Includes --plugin.
  --no-plugin       After an earlier setup, remove what the Silo plugin needs here.
  --proxy ADDRESS   Block at a reverse proxy on another machine. The address is the
                    proxy's private one, such as 192.168.1.20. Prints a command to run
                    on the proxy. Can be run again, it's the same command each time.
  --no-sharing      Don't tell CrowdSec's central service about the attacks it sees,
                    and go without its community blocklist.
  --no-input        Ask nothing. Fails if the Silo container isn't clear.
E
}

die() { echo "$*" >&2; exit 1; }

# Asks until the answer is yes or no. If there's nobody to answer, it's no.
yes_no() {
  while :; do
    printf '%s [y/n] ' "$1"
    read -r answer || { echo; return 1; }
    case "$answer" in [Yy]|[Yy][Ee][Ss]) return 0 ;; [Nn]|[Nn][Oo]) return 1 ;; esac
  done
}

# Without /dev/null, commands in the container would swallow the next answers.
crowdsec() { docker compose exec -T crowdsec "$@" </dev/null; }

valid_name() {
  case "$1" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*) return 1 ;; esac
}

# An IPv4 or IPv6 address, or a range such as 203.0.113.0/24. A bad entry would
# stop CrowdSec from starting.
valid_address() {
  printf '%s\n' "$1" | awk '
    function bad() { failed = 1; exit 1 }
    {
      n = split($0, part, "/"); addr = part[1]; max = 32
      if (n < 1 || n > 2) bad()
      if (addr ~ /:/) {
        max = 128
        if (addr !~ /^[0-9A-Fa-f:]+$/ || addr ~ /:::/ || addr ~ /^:[^:]/ || addr ~ /[^:]:$/) bad()
        rest = addr; doubles = gsub(/::/, " ", rest)
        count = split(addr, group, ":"); used = 0
        for (i = 1; i <= count; i++) { if (length(group[i]) > 4) bad(); if (group[i] != "") used++ }
        if (doubles > 1 || (doubles == 1 && used > 7) || (doubles == 0 && used != 8)) bad()
      } else {
        if (split(addr, octet, ".") != 4) bad()
        for (i = 1; i <= 4; i++)
          if (octet[i] !~ /^[0-9]+$/ || octet[i] ~ /^0[0-9]/ || length(octet[i]) > 3 || octet[i] + 0 > 255) bad()
      }
      if (n == 2 && (part[2] !~ /^[0-9]+$/ || length(part[2]) > 3 || part[2] + 0 < 1 || part[2] + 0 > max)) bad()
    }
    END { exit failed }'
}

# On a home network, or a VPN such as Tailscale. What the proxy and CrowdSec tell each other
# isn't encrypted, so it has to stay on a private network.
private_ipv4() {
  case "$1" in
    */*|*:*) return 1 ;;
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) ;;
    *) return 1 ;;
  esac
  valid_address "$1"
}

# Prints "name state" for every container made from Silo's image.
find_silo() {
  ids=$(docker ps -aq) || return 1
  [ -n "$ids" ] || return 0
  # shellcheck disable=SC2086 # one argument per id
  docker inspect --format '{{.Name}} {{.State.Status}} {{.Config.Image}}' $ids |
    while read -r name state image; do
      case "$image" in
        *silo-server/silo-server|*silo-server/silo-server[:@]*) echo "${name#/} $state" ;;
      esac
    done
}

choose_container() {
  found=$(find_silo) || die "Couldn't list containers. Is Docker running, and are you allowed to use it?
Fix that, or name the container yourself: ./setup.sh --container NAME"
  count=$(printf '%s' "$found" | grep -c '' || true)
  if [ "$count" -eq 0 ]; then
    die "No Silo container found. Start Silo first, or find its name with 'docker ps -a' and run:
  ./setup.sh --container NAME"
  elif [ "$count" -eq 1 ]; then
    container=${found%% *}
    echo "Found Silo: $container (${found#* })"
    return
  fi
  echo "Found more than one Silo container:"
  printf '%s\n' "$found" | awk '{ printf "  %d) %s (%s)\n", NR, $1, $2 }'
  [ "$ask" = yes ] || die "Pick one: ./setup.sh --container NAME"
  while :; do
    printf 'Which one should CrowdSec watch? [1-%s] ' "$count"
    read -r pick || die "Cancelled, nothing written."
    case "$pick" in ''|*[!0-9]*|0*|????*) continue ;; esac
    [ "$pick" -le "$count" ] && break
  done
  container=$(printf '%s\n' "$found" | awk -v n="$pick" 'NR == n { print $1 }')
}

ask_allow() {
  cat <<'E'

Your home's public address, so you can't lock yourself out. A web search for
"what is my IP" from home shows it. LAN addresses are never banned anyway.
E
  while :; do
    printf 'Address or range to never ban (Enter to skip): '
    read -r allow || { echo; allow=; }
    ok=yes
    for a in $allow; do
      valid_address "$a" || { echo "Not an IP address or range: $a"; ok=no; }
    done
    [ "$ok" = yes ] && return
  done
}

ask_sharing() {
  cat <<'E'

CrowdSec can tell its central service about the attacks it sees: the address, the time and
the rule. In return, it also blocks addresses that attacked others, once blocking is on.
E
  printf 'Take part? [Y/n] '
  read -r answer || die "Cancelled, nothing written."
  case "$answer" in [Nn]|[Nn][Oo]) sharing=no ;; esac
}

ask_plugin() {
  printf "\nA plugin can show all this in Silo's admin area: who is banned, and whether this works.\n"
  printf 'Use the plugin? [Y/n] '
  read -r answer || die "Cancelled, nothing written."
  case "$answer" in [Nn]|[Nn][Oo]) ;; *) plugin=yes ;; esac
}

ask_changes() {
  cat <<'E'

The plugin can also let you add and remove bans, choose addresses that are never banned,
set what leads to a ban, and turn blocking on and off. Everyone who is an admin in Silo
could then do that.
E
  printf 'Allow changes in the plugin? [y/N] '
  read -r answer || die "Cancelled, nothing written."
  case "$answer" in [Yy]|[Yy][Ee][Ss]) changes=yes ;; *) changes=no ;; esac
}

write_allowlist() {
  ips= ranges=
  for a in $allow; do
    case "$a" in
      */*) ranges="$ranges $a" ;;
      *:*) ranges="$ranges $a/64" ;; # IPv6 is banned by /64, so allow all of it
      *) ips="$ips $a" ;;
    esac
  done
  {
    cat <<'E'
# Addresses that must never be banned. Private LAN ranges are already skipped by
# other files. IPv6 is banned by /64, so list a whole /64 under cidr, not one address
# under ip. After editing: docker compose restart crowdsec
name: local/silo-allowlist
description: "Addresses to never ban"
whitelist:
  reason: "trusted address"
  ip:
    - "192.0.2.1" # example, not a real address
E
    for a in $ips; do echo "    - \"$a\""; done
    if [ -n "$ranges" ]; then
      echo "  cidr:"
      for a in $ranges; do echo "    - \"$a\""; done
    else
      echo "  cidr: []"
    fi
  } > "$allowlist"
}

# Adds an address to an allowlist that's already there, if it still looks like the one above.
add_to_allowlist() {
  new=$(awk -v address="$1" '
    BEGIN { list = "ip"; if (address ~ /:/) { list = "cidr"; address = address "/64" } }
    $0 == "  " list ": []" && !done { print "  " list ":"; print "    - \"" address "\""; done = 1; next }
    after && /^    - / && !done { print "    - \"" address "\""; done = 1 }
    { print; after = ($0 == "  " list ":") }
    END { exit !done }' "$allowlist") || return 1
  printf '%s\n' "$new" > "$allowlist"
}

random_key() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

write_env() {
  key=$(random_key)
  offline=false
  [ "$sharing" = yes ] || offline=true
  (
    umask 077
    sed -e "s/^BOUNCER_KEY=$/BOUNCER_KEY=$key/" \
        -e "s/^SILO_CONTAINER=$/SILO_CONTAINER=$container/" \
        -e "s/^DISABLE_ONLINE_API=.*/DISABLE_ONLINE_API=$offline/" .env.example > .env
  )
}

setting() { sed -n "s/^$1=//p" .env | tail -n 1 | tr -d "\"'\r"; }

# This machine's address on Docker's default network. Every container can reach it, other
# machines can't, and it exists before any container starts.
docker_address() {
  docker network inspect bridge --format '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' |
    grep -E '^[0-9]+\.[0-9.]+$' | head -n 1
}

set_setting() {
  others=$(grep -v "^$1=" .env)
  printf '%s\n%s=%s\n' "$others" "$1" "$2" > .env
}

add_profile() {
  profiles=$(setting COMPOSE_PROFILES)
  case ",$profiles," in
    *",$1,"*) ;;
    *) set_setting COMPOSE_PROFILES "${profiles:+$profiles,}$1" ;;
  esac
}

# Turns on the helper that answers the plugin. Changes only what isn't set yet.
prepare_plugin() {
  case "$(setting HELPER_ADDRESS)" in
    ''|127.*|localhost)
      address=$(docker_address) || true
      [ -n "$address" ] || die "Couldn't find Docker's own address on this machine. In .env, set HELPER_ADDRESS to this
machine's private address, then run: ./setup.sh --plugin"
      set_setting HELPER_ADDRESS "$address" ;;
  esac
  [ -n "$(setting PLUGIN_KEY)" ] || { set_setting PLUGIN_KEY "helper-$(random_key)"; new_code=yes; }
  [ -z "$changes" ] || [ "$(setting PLUGIN_CHANGES)" = "$changes" ] || set_setting PLUGIN_CHANGES "$changes"
  # The helper shows the allowlist, and has no rights to files that only their owner can read.
  chmod a+rx crowdsec/parsers
  chmod a+r "$allowlist"
  add_profile plugin
}

# Blocking stays as it is.
remove_plugin() {
  docker compose --profile plugin rm -sf helper
  # Nobody updates the page's blocklists anymore, so they shouldn't block anyone either.
  crowdsec sh -c 'rm -f /settings/blocklist /settings/lists.json /settings/list-* /settings/proxies* /settings/blocked-*' ||
    echo "Blocklists from the plugin, if there are any, stop blocking in 2 days."
  set_setting COMPOSE_PROFILES "$(echo ",$(setting COMPOSE_PROFILES)," | sed 's/,plugin,/,/; s/^,*//; s/,*$//')"
  set_setting PLUGIN_KEY ""
  set_setting PLUGIN_CHANGES ""
}

# This machine's address that the proxy can reach, in $own. Docker opens CrowdSec's port on one address.
# If that's already another network's, the relay does it, and also for a VPN, because Docker can't
# start CrowdSec while an address is missing.
find_own_address() {
  first=
  [ "$need_env" = yes ] || first=$(setting LAPI_ADDRESS)
  old=no
  case "$first" in
    ''|127.*|localhost) first= ;;
    # v0.1.0 set this for the Silo plugin. Other machines can't reach it.
    "$(docker_address)") first= old=yes ;;
    # This machine may have got another address since. Docker can't start CrowdSec with the old one.
    *) if have=$(ip -4 -o addr 2>/dev/null) && ! echo "$have" | grep -qF " $first/"; then gone=$first first=; fi ;;
  esac
  route=$(ip -4 route get "$proxy" 2>/dev/null | head -n 1) || true
  own=$(echo "$route" | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  device=$(echo "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
  [ "$own" != "$proxy" ] || die "$proxy is this machine itself. To block here: ./setup.sh --block"
  if ! private_ipv4 "$own"; then
    own=$first # someone may know better
    [ -n "$own" ] || die "Couldn't find out which private address this machine has for $proxy. If you know it, set
LAPI_ADDRESS in .env to it, then run this again."
  elif [ -n "$first" ]; then
    # It may be another one on the same network, which someone chose.
    if ip -4 -o addr show dev "$device" 2>/dev/null | grep -qF " $first/"; then own=$first; else relay=yes; fi
  elif [ "$device" != "$(ip -4 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)" ]; then
    relay=yes
  else
    moved=$old
  fi
}

bouncer_runs() {
  id=$(docker compose --profile enforce ps -aq bouncer)
  [ -n "$id" ] || return 1
  case "$(docker inspect --type container --format '{{.State.Status}}' "$id")" in
    created|exited) return 1 ;;
  esac
}

# The Silo plugin can switch blocking off while the bouncer keeps running.
switched_off() { [ "$(crowdsec cat /settings/blocking 2>/dev/null)" = off ]; }
switch_blocking() { crowdsec sh -c "echo $1 > /settings/blocking"; }
blocking_is_on() { bouncer_runs && ! switched_off; }

start_crowdsec() {
  echo "Starting CrowdSec. The first time, it has to be downloaded."
  docker compose up -d ||
    die "Couldn't start CrowdSec, see above. If a port is taken, change LAPI_PORT, HELPER_PORT or
LISTS_PORT in .env. Then run ./setup.sh again."
  # The bouncer uses the same address as the API, so if it's on, it has to follow a change.
  if bouncer_runs; then docker compose --profile enforce up -d; fi
  wait_for_crowdsec
}

wait_for_crowdsec() {
  echo "Waiting for CrowdSec..."
  tries=0
  until crowdsec cscli lapi status >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || die "CrowdSec isn't answering. Look at: docker compose logs crowdsec"
    sleep 2
  done
}

# Waits until check.sh says this. Gives up after a number of tries.
wait_for_check() {
  tries=0
  until ./check.sh --since 1h </dev/null 2>/dev/null | grep -qF "$1"; do
    tries=$((tries + 1))
    [ "$tries" -lt "$2" ] || return 1
    sleep 2
  done
}

# The last rejected sign-in since a time. Quoted text can come from the client.
rejected_since() {
  docker logs --since "$1" "$silo" 2>&1 | grep '/auth/login' | awk '
    /^\{/ { if ($0 ~ /[{,] *"status": *"?4(01|29)"?[,}]/) last = $0; next }
    { raw = $0; gsub(/"([^"\\]|\\.)*"/, "", raw); if (raw ~ / status=4(01|29)( |$)/) last = $0 }
    END { if (last != "") print last }'
}

client_address() {
  printf '%s\n' "$1" | awk '
    /^\{/ {
      if (match($0, /[{,] *"client_ip": *"[^"\\]*"/)) {
        $0 = substr($0, RSTART, RLENGTH - 1); sub(/.*"/, ""); print
      }
      next
    }
    { gsub(/"([^"\\]|\\.)*"/, "") }
    match($0, / client_ip=[^ ]+/) { print substr($0, RSTART + 11, RLENGTH - 11) }'
}

# Would CrowdSec ignore a sign-in line like this one? Raises no alerts.
never_banned() {
  printf '%s\n' "$1" | docker compose exec -T crowdsec sh /silo/problems.sh explain 2>&1 |
    grep -q 'ignored by whitelist'
}

# CrowdSec answers a few seconds before it follows Silo's log, and misses what comes in
# between. If this message ever changes, that only costs a few seconds.
wait_for_log() {
  id=$(docker compose ps -q crowdsec)
  started=$(docker inspect --format '{{.State.StartedAt}}' "$id")
  tries=0
  until docker logs --since "$started" "$id" 2>&1 | grep -qF 'connected to container logs'; do
    tries=$((tries + 1))
    [ "$tries" -lt 15 ] || return 0
    sleep 1
  done
}

# Lets the proxy get the bans, and shows what to run there.
connect_proxy() {
  name=proxy-$proxy
  port=$(setting LAPI_PORT)
  lists_port=$(setting LISTS_PORT)
  # Made from this machine's own key, so that it's the same each time.
  proxy_key=$(printf '%s proxy %s' "$(setting BOUNCER_KEY)" "$proxy" | sha256sum | cut -c 1-64)
  crowdsec cscli bouncers delete "$name" --ignore-missing >/dev/null 2>&1 || true
  crowdsec cscli bouncers add "$name" --key "$proxy_key" >/dev/null ||
    die "Couldn't add the proxy to CrowdSec, see above."
  # The same made-up line as in check.sh.
  try_line="time=$(date -u +%Y-%m-%dT%H:%M:%S.000Z) level=INFO msg=\"apiv2 request\" component=apiv2"
  try_line="$try_line request_id=0 api_major=2 operation_id=login method=POST path_pattern=/api/v2/auth/login"
  try_line="$try_line status=401 status_class=4xx error_code=none auth_class=public duration_ms=1 body_bytes=1"
  if ! never_banned "$try_line client_ip=$proxy"; then
    # A ban on the proxy would cut off everyone who comes through it.
    if add_to_allowlist "$proxy"; then
      docker compose restart crowdsec
      wait_for_crowdsec
    else
      echo "So that the proxy itself is never banned, add $proxy to $allowlist, then run:"
      echo "  docker compose restart crowdsec"
    fi
  fi
  cat <<E

Now run this on the proxy, $proxy. It needs Linux and Docker there. Without Docker,
see docs/proxy.md. Treat it like a password, because there's a key in it.

docker rm -f crowdsec-for-silo-proxy crowdsec-for-silo-proxy-bouncer-1 2>/dev/null
docker run -d --name crowdsec-for-silo-proxy --restart unless-stopped --network host \\
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \\
  -e LAPI_ADDRESS=$own -e LAPI_PORT=${port:-8081} -e LISTS_PORT=${lists_port:-8083} \\
  -e BOUNCER_KEY=$proxy_key \\
  $(sed -n 's/^ *image: \(.*-bouncer:.*\)/\1/p' docker-compose.yml)

E
  while [ "$ask" = yes ]; do
    printf 'Press Enter when you have done that, or type s to skip: '
    read -r answer || { echo; return 0; }
    case "$answer" in [Ss]|[Ss][Kk][Ii][Pp]) return 0 ;; esac
    if wait_for_check "OK    Bouncer '$name'" 15; then
      echo "The proxy is connected. It blocks everyone who gets banned."
      return 0
    fi
    cat <<E
The proxy hasn't asked for the bans yet. It has to be able to reach $own on the ports
${port:-8081} and ${lists_port:-8083}. A firewall on this machine, or the access rules of a VPN, may have to allow that.
On the proxy, this shows what's wrong: docker logs crowdsec-for-silo-proxy
E
  done
}

# Waits for a real failed sign-in and puts its log line in $line. Empty if skipped.
try_sign_in() {
  wait_for_log
  if [ -n "$proxy" ]; then where="at the address that goes through the proxy"; else where="the way you usually do"; fi
  printf '\nNow try it: open Silo %s, and sign in once with a wrong password.\n' "$where"
  since=$(date +%s)
  while :; do
    line=
    printf 'Press Enter when you have done that, or type s to skip: '
    read -r answer || { echo; return 0; }
    case "$answer" in [Ss]|[Ss][Kk][Ii][Pp]) return 0 ;; esac
    tries=0
    while [ "$tries" -lt 5 ]; do
      line=$(rejected_since "$since")
      [ -z "$line" ] || break
      tries=$((tries + 1))
      sleep 1
    done
    if [ -z "$line" ]; then
      cat <<'E'
Silo's log shows no wrong password since then, so try once more. If this keeps happening,
look at Silo's log settings: the level must be info or debug, and the quiet list must not
include "apiv2" or "apiv2 request".
E
    elif wait_for_check "OK    CrowdSec is reading Silo's log" 5; then
      return 0
    else
      echo "Silo logged it, but CrowdSec hasn't read it yet. Try once more."
    fi
  done
}

# Offers to never ban the address that the sign-in came from.
offer_allow() {
  address=$(client_address "$line")
  valid_address "$address" || return 0
  if [ "$address" = "$proxy" ]; then
    cat <<E

Silo saw the proxy's address, $proxy, instead of yours. Until that's fixed, guessing
through the proxy isn't detected. In Silo's settings, add the proxy to the trusted proxies.
Then run this again.
E
    return 0
  fi
  printf '\nIt works. The wrong password came from %s.\n' "$address"
  if never_banned "$line"; then
    echo "That address is never banned, so you can't lock yourself out from there."
  elif ! yes_no "Is that your own address?"; then
    cat <<'E'
Then someone else tried to sign in, or Silo sees a proxy's address instead of yours. For a
proxy, read docs/proxy.md before you turn on blocking.
E
  elif [ "$need_allowlist" = yes ]; then
    allow="$allow $address"
    apply_allow
    echo "It will never be banned."
  elif add_to_allowlist "$address"; then
    docker compose restart crowdsec
    wait_for_crowdsec
    echo "It will never be banned."
  else
    echo "So that it's never banned, add it to $allowlist, then run:"
    echo "  docker compose restart crowdsec"
  fi
}

apply_allow() {
  write_allowlist
  docker compose restart crowdsec
  wait_for_crowdsec
}

ask_block() {
  cat <<'E'

Blocking stops an address at this machine's firewall after too many wrong passwords. It
can't do that for people who come through a reverse proxy on another machine, or a tunnel
such as Cloudflare Tunnel. If that's everyone, say no. For a proxy, there's
./setup.sh --proxy ADDRESS, explained in docs/proxy.md.
E
  if yes_no "Turn on blocking?"; then block=yes; fi
}

turn_on_blocking() {
  echo "Turning on blocking. The first time, it has to be downloaded."
  switch_blocking on
  docker compose --profile enforce up -d ||
    die "Couldn't turn on blocking, see above. CrowdSec is running, but it only detects."
  wait_for_check "OK    Blocking is on" 20 || true # the check at the end says what's wrong
}

# The plugin can only switch a bouncer that runs. Until someone turns it on, it does nothing.
prepare_switch() {
  if [ "$(setting PLUGIN_CHANGES)" = yes ]; then
    if bouncer_runs; then return; fi
    echo "Getting blocking ready, so that it can be turned on in Silo. It stays off for now."
    switch_blocking off
    docker compose --profile enforce up -d ||
      die "Couldn't start the bouncer, see above. Everything else is running."
  elif bouncer_runs && switched_off; then
    docker compose --profile enforce rm -sf bouncer
    switch_blocking on # for when someone starts it by hand
  fi
}

# Puts what the Silo plugin needs in $code.
connect_plugin() {
  tries=0
  until docker compose exec -T helper wget -q -T 5 -O /dev/null http://127.0.0.1:8080/health </dev/null 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || die "The plugin's helper isn't answering. Look at: docker compose logs helper"
    sleep 2
  done
  url=http://$(docker compose port helper 8080)
  # Try it from Silo's own network, with the CrowdSec image because it has wget.
  image=$(docker inspect --format '{{.Config.Image}}' "$(docker compose ps -q crowdsec)")
  docker run --rm --network "container:$silo" --entrypoint wget "$image" \
    -q -T 5 -O /dev/null "$url/health" ||
    die "Silo can't reach the plugin's helper at $url. A firewall on this machine may be
blocking containers. If you changed HELPER_ADDRESS in .env yourself, check that too."
  code="$url#$(setting PLUGIN_KEY)"
}

container= allow= ask=yes block=no plugin=no no_plugin=no changes= proxy= own= moved=no relay=no gone= sharing= line= code= new_code=no
[ -t 0 ] || ask=no
while [ $# -gt 0 ]; do
  case "$1" in
    --container)
      valid_name "${2-}" || die "--container needs a container name"
      container=$2; shift 2 ;;
    --allow)
      valid_address "${2-}" || die "--allow needs an IP address or range, not '${2-}'"
      allow="$allow $2"; shift 2 ;;
    --block) block=yes; shift ;;
    --plugin) plugin=yes; shift ;;
    --changes)
      case "${2-}" in yes|no) ;; *) die "--changes needs yes or no" ;; esac
      changes=$2 plugin=yes; shift 2 ;;
    --no-plugin) no_plugin=yes; shift ;;
    --proxy)
      private_ipv4 "${2-}" || die "--proxy needs the proxy's private IPv4 address, such as 192.168.1.20, not '${2-}'"
      proxy=$2; shift 2 ;;
    --no-sharing) sharing=no; shift ;;
    --no-input) ask=no; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

docker compose version >/dev/null 2>&1 ||
  die "This needs Docker with the Compose plugin: https://docs.docker.com/compose/install/linux/"

if [ "$no_plugin" = yes ]; then
  [ "$plugin" = no ] || die "--no-plugin doesn't go together with --plugin or --changes"
  [ -e .env ] || die "This isn't set up yet, so there's nothing to remove."
  remove_plugin
  prepare_switch
  printf "\nDone. If the plugin is still in Silo, uninstall it there too.\n\nChecking everything:\n"
  exec ./check.sh </dev/null
fi

need_env=yes need_allowlist=yes try=$ask
[ -e .env ] && { need_env=no; echo ".env already exists, leaving it alone"; }
[ -e "$allowlist" ] && { need_allowlist=no; echo "$allowlist already exists, leaving it alone"; }

if [ "$need_env" = yes ]; then
  [ -n "$container" ] || choose_container
  silo=$container
else
  silo=${container:-$(setting SILO_CONTAINER)}
  [ -n "$silo" ] || die "SILO_CONTAINER is empty in .env. Set it to your Silo container's name."
  [ "$plugin" = no ] || [ "$block" = yes ] || try=no
fi
silo_state=$(docker inspect --type container --format '{{.State.Status}}' "$silo") ||
  die "Couldn't find the Silo container '$silo', see above."
[ "$silo_state" = running ] ||
  die "The Silo container '$silo' is $silo_state, not running. Start it, then run this again."

[ -z "$proxy" ] || find_own_address

# Ask this before writing anything, so that cancelling leaves nothing half done.
if [ "$need_env" = yes ] && [ "$ask" = yes ]; then
  [ -n "$sharing" ] || ask_sharing
  [ "$plugin" = yes ] || ask_plugin
fi
if [ "$plugin" = yes ] && [ "$ask" = yes ] && [ -z "$changes" ]; then
  [ "$need_env" = yes ] || changes=$(setting PLUGIN_CHANGES)
  [ -n "$changes" ] || ask_changes
fi
: "${sharing:=yes}"
[ -z "$proxy" ] || allow="$allow $proxy" # only matters for a new allowlist
[ "$need_allowlist" = yes ] && { write_allowlist; echo "Wrote $allowlist"; }
[ "$need_env" = yes ] && { write_env; echo "Wrote .env"; }
if [ "$(setting SILO_CONTAINER)" != "$silo" ]; then
  set_setting SILO_CONTAINER "$silo"
  echo "CrowdSec now watches the container '$silo'"
fi

[ "$plugin" = yes ] && prepare_plugin
if [ -n "$proxy" ]; then
  if [ "$relay" = yes ]; then
    more=$(setting PROXY_ADDRESSES)
    case ",$more," in *",$own,"*) ;; *) set_setting PROXY_ADDRESSES "${more:+$more,}$own" ;; esac
    add_profile relay
    [ -z "$gone" ] || set_setting LAPI_ADDRESS 127.0.0.1
  elif [ "$(setting LAPI_ADDRESS)" != "$own" ]; then
    set_setting LAPI_ADDRESS "$own"
  fi
  add_profile proxy
  [ -z "$gone" ] || echo "This machine doesn't have the address $gone any more. If you have other proxies that used it, run
this for each of them too."
fi
start_crowdsec
[ -z "$proxy" ] || connect_proxy
if [ "$try" = yes ]; then
  try_sign_in
  if [ -n "$line" ]; then
    offer_allow
  elif [ "$need_allowlist" = yes ] && [ "${allow# }" = "$proxy" ]; then
    ask_allow
    [ -z "$allow" ] || { allow="$allow $proxy"; apply_allow; }
  fi
  [ "$block" = yes ] || [ -n "$proxy" ] || blocking_is_on || ask_block
fi
[ "$block" = yes ] && turn_on_blocking
[ "$plugin" = yes ] && { prepare_switch; connect_plugin; }

printf '\nChecking everything:\n'
result=0
./check.sh </dev/null || result=$?
if [ -n "$code" ]; then
  if [ "$new_code" = yes ]; then
    printf '\nThe last part is in Silo:\n'
  else
    printf "\nThe plugin's connection code is the same as before. If the plugin already has it, you're\ndone. Otherwise, in Silo:\n"
  fi
  cat <<E

1. In the admin area, open Plugins, then Catalog. Under "Repositories", choose "Add
   repository". The name is crowdsec-for-silo, and the address is:

  https://github.com/jimmy-1990/crowdsec-for-silo/releases/latest/download/catalog.json

2. Under "Other sources", install "CrowdSec status" and open it.
3. Paste this connection code, choose "Check connection", then save. Treat the code like a
   password.

  $code

The page is then in the admin menu, under "Plugin apps".
E
  if [ "$(setting PLUGIN_CHANGES)" = yes ]; then
    echo "Silo's admins can make changes there. To turn that off: ./setup.sh --changes no"
  else
    echo "The plugin only shows things. To also make changes there: ./setup.sh --changes yes"
  fi
  if crowdsec cscli bouncers inspect silo-plugin >/dev/null 2>&1; then
    cat <<'E'

This replaces the code from v0.1.0. When the plugin accepts the new one, delete the old one:
  docker compose exec crowdsec cscli bouncers delete silo-plugin
E
  fi
elif [ "$plugin" = no ]; then
  if [ "$moved" = yes ] && crowdsec cscli bouncers inspect silo-plugin >/dev/null 2>&1; then
    printf "\nIf the Silo plugin still has its connection code from v0.1.0, that doesn't work any more.\n"
  fi
  printf '\nTo see all this inside Silo too: ./setup.sh --plugin\n'
fi
exit "$result"
