#!/bin/sh
# Writes .env and the allowlist. Never overwrites either one.
set -euf
cd "$(dirname "$0")"
allowlist=crowdsec/parsers/silo-allowlist.yaml

usage() {
  cat <<'E'
Usage: ./setup.sh [--container NAME] [--allow ADDRESS]... [--no-input]

  --container NAME  Silo's container name. Found automatically if left out.
  --allow ADDRESS   Never ban this address or range. Can be repeated.
                    An IPv6 address counts as its whole /64.
  --no-input        Ask nothing. Fails if the Silo container isn't clear.
E
}

die() { echo "$*" >&2; exit 1; }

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
    read -r allow || die "Cancelled, nothing written."
    ok=yes
    for a in $allow; do
      valid_address "$a" || { echo "Not an IP address or range: $a"; ok=no; }
    done
    [ "$ok" = yes ] && return
  done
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

write_env() {
  key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  (
    umask 077
    sed -e "s/^BOUNCER_KEY=$/BOUNCER_KEY=$key/" \
        -e "s/^SILO_CONTAINER=$/SILO_CONTAINER=$container/" .env.example > .env
  )
}

container= allow= ask=yes
[ -t 0 ] || ask=no
while [ $# -gt 0 ]; do
  case "$1" in
    --container)
      valid_name "${2-}" || die "--container needs a container name"
      container=$2; shift 2 ;;
    --allow)
      valid_address "${2-}" || die "--allow needs an IP address or range, not '${2-}'"
      allow="$allow $2"; shift 2 ;;
    --no-input) ask=no; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

need_env=yes need_allowlist=yes
[ -e .env ] && { need_env=no; echo ".env already exists, leaving it alone"; }
[ -e "$allowlist" ] && { need_allowlist=no; echo "$allowlist already exists, leaving it alone"; }

# Ask everything first, so that cancelling leaves nothing half done.
[ "$need_env" = yes ] && [ -z "$container" ] && choose_container
[ "$need_allowlist" = yes ] && [ -z "$allow" ] && [ "$ask" = yes ] && ask_allow
[ "$need_allowlist" = yes ] && { write_allowlist; echo "Wrote $allowlist"; }
[ "$need_env" = yes ] && { write_env; echo "Wrote .env"; }
echo "Next: docker compose up -d"
