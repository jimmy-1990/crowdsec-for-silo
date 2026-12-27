#!/bin/sh
# Finds what's set up wrong, as far as CrowdSec's container can tell. start.sh runs this every
# minute, and the page's helper reads the result from /settings/problems: one problem per line,
# a code and sometimes a detail. check.sh runs it with "now", which prints the ones that it
# can't find itself and saves nothing. With "explain", it says what CrowdSec makes of the log
# lines that it's given.
# Only results leave this container, never anyone's address or a line from Silo's log.
set -u
api=http://socket-proxy:2375
rules=/etc/crowdsec/scenarios
marker="# Written by crowdsec-for-silo"
state=/tmp/problems # kept until this container is made again

# This starts a second CrowdSec for a few seconds. Without its own settings, that one would open
# the same ports. If the first one is still starting, it then couldn't have them, and the page's
# helper would get no answer until the next restart.
explain() {
  cp /etc/crowdsec/config.yaml "$state/config.yaml"
  touch "$state/config.yaml.local"
  if [ -s /etc/crowdsec/config.yaml.local ]; then cp /etc/crowdsec/config.yaml.local "$state/config.yaml.local"; fi
  yq -n "load(\"$state/config.yaml.local\") // {} | .prometheus.enabled = false | .pprof.enabled = false" > "$state/ports-off" &&
    mv "$state/ports-off" "$state/config.yaml.local" &&
    cscli -c "$state/config.yaml" explain -v -f "$1" --type silo
}

# The rules are copied when CrowdSec starts. Only the limit in them may differ.
check_rules() {
  for file in /silo/scenarios/*.yaml; do
    copy=$rules/${file##*/}
    if ! grep -v '^capacity:' "$copy" 2>/dev/null | cmp -s - "$state/rule-${file##*/}"; then
      echo "rules-changed ${file##*/}"
      return
    fi
  done
}

# Files that someone wrote themselves win over the page's settings, see start.sh.
check_own_settings() {
  [ -e /settings/limits ] || return 0
  own=/etc/crowdsec/profiles.yaml.local
  [ ! -e "$own" ] || grep -qF "$marker" "$own" || echo "own-profiles $own"
  own=/etc/crowdsec/config.yaml.local
  grep -q '^second=' /settings/limits || return 0
  [ ! -e "$own" ] || grep -qF "$marker" "$own" || echo "own-config $own"
}

# Would a stranger who guesses passwords get banned? This tries made-up lines, from addresses
# that nobody has, and raises no alert. It takes a few seconds. All of them have to count: an
# exception can be for IPv4 only.
try_guessing() {
  for address in 203.0.113.77 198.51.100.77 2001:db8:77::77; do
    echo "time=$(date -u +%Y-%m-%dT%H:%M:%S.000Z) level=INFO msg=\"password sign-in refused\"" \
      "component=auth reason=\"unknown name\" client_ip=$address"
  done > "$state/guesses"
  if ! explain "$state/guesses" > "$state/explained" 2>/dev/null; then
    echo not-tried
  elif [ "$(grep -cE 'local/silo-bf(-ipv6)?$' "$state/explained")" -eq 3 ]; then
    return
  elif grep -q 'ignored by whitelist' "$state/explained"; then
    echo nobody-banned
  else
    echo not-counted
  fi
}

# The running container that is Silo, going by its image, if there's exactly one.
other_silo() {
  wget -q -T 5 -O - "$api/containers/json" 2>/dev/null |
    yq -p json -o yaml '.[] | select(.Image | test("silo-server/silo-server([:@]|$)")) | .Names[0]' > "$state/others" 2>/dev/null
  [ "$(grep -c . "$state/others")" -ne 1 ] || tr -d '/' < "$state/others"
}

# Silo's container, and which address Docker shows when it hides a visitor's.
check_container() {
  gateways=
  if ! wget -q -T 5 -O /dev/null "$api/_ping" 2>/dev/null; then
    echo no-docker
    return 1
  fi
  if ! wget -q -T 5 -O - "$api/containers/$SILO_CONTAINER/json" > "$state/silo" 2>/dev/null; then
    echo "no-container $SILO_CONTAINER $(other_silo)"
    return 1
  fi
  status=$(yq -p json -o yaml '.State.Status' "$state/silo")
  if [ "$status" != running ]; then
    echo "container-stopped $SILO_CONTAINER $(other_silo)"
    return 1
  fi
  # A new container has a new log.
  id=$(yq -p json -o yaml '.Id' "$state/silo")
  if [ "$id" != "$(cat "$state/id" 2>/dev/null)" ]; then
    rm -f "$state/log" "$state/read"
    echo "$id" > "$state/id"
  fi
  created=$(yq -p json -o yaml '.Created' "$state/silo" | cut -c1-19)
  gateways=$(yq -p json -o yaml '.NetworkSettings.Networks[] | (.Gateway, .IPv6Gateway) | select(. != null and . != "")' "$state/silo" | tr '\n' ' ')
}

# CrowdSec's API must not be open to everyone. The same addresses are fine as in check.sh.
check_api() {
  wget -q -T 5 -O - "$api/containers/json" 2>/dev/null |
    me=$(hostname) yq -p json -o yaml '.[] | select(.Id | contains(strenv(me))) | .Ports[] | select(.PrivatePort == 8080 and .PublicPort != null) | .IP + " " + .PublicPort' 2>/dev/null |
    while read -r address port; do
      case "$address" in
        127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) ;; # VPNs such as Tailscale
        [Ff][CcDd]*:*|::1) ;;
        *) echo "open-api $address $port"; break ;;
      esac
    done
}

# When each kind of line was last in Silo's log, in UTC. Quoted text can come from a visitor.
read_log() {
  rm -f "$state/unreadable"
  { wget -q -T 20 -O - "$api/containers/$SILO_CONTAINER/logs?stdout=1&stderr=1&timestamps=1&since=$1" 2>/dev/null ||
    touch "$state/unreadable"; } |
    tr -cd '\n -~' | awk -v gateways="$gateways" '
      BEGIN { n = split(gateways, list, " "); for (i = 1; i <= n; i++) hidden[list[i]] = 1 }
      # Docker puts a few bytes and the time before each line.
      !match($0, /^.?.?.?.?[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:]*/) { next }
      { at = substr($0, RLENGTH - 18, 19); request = index($0, "\"apiv2 request\""); refused = 0 }
      request { last["request"] = at }
      !request && !(refused = $0 ~ /(msg=|"msg": *)"password sign-in refused"/) { next }
      request && !index($0, "/auth/login") { next }
      {
        sub(/^[^ ]* /, "")
        if (/^\{/) {
          wrong = $0 ~ /[{,] *"status": *"?401"?[,}]/
          address = match($0, /[{,] *"client_ip": *"[^"\\]*"/) ? substr($0, RSTART, RLENGTH - 1) : ""
          sub(/.*"/, "", address)
        } else {
          gsub(/"([^"\\]|\\.)*"/, "")
          wrong = $0 ~ / status=401( |$)/
          address = match($0, / client_ip=[^ ]+/) ? substr($0, RSTART + 11, RLENGTH - 11) : ""
        }
        if (refused) last["refused"] = at
        else if (wrong) last["wrong"] = at
        if (address in hidden) last["hidden"] = at
      }
      END { for (what in last) print what, last[what] }'
}

last() { sed -n "s/^$1 //p" "$state/log" | sort | tail -n 1; }

older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort | head -n 1)" = "$1" ]; }

check_log() {
  now=$(date +%s)
  day_ago=$(date -u -d "@$((now - 86400))" +%Y-%m-%dT%H:%M:%S)
  # A few seconds twice are fine. After a long break, a day is enough.
  since=$(cat "$state/read" 2>/dev/null)
  [ "${since:-0}" -gt $((now - 86400)) ] || since=$((now - 86400))
  touch "$state/log"
  read_log "$since" > "$state/new"
  if [ -e "$state/unreadable" ]; then
    echo "no-log $SILO_CONTAINER"
    return
  fi
  for what in request refused wrong hidden; do
    at=$({ last "$what"; sed -n "s/^$what //p" "$state/new"; } | sort | tail -n 1)
    [ -z "$at" ] || older "$at" "$day_ago" || echo "$what $at"
  done > "$state/log.new"
  mv "$state/log.new" "$state/log"
  echo $((now - 5)) > "$state/read"

  # Since when. The helper knows whether anyone made a request after that.
  if [ -z "$(last request)" ]; then
    from=$day_ago
    older "$created" "$from" || from=$created
    echo "no-requests ${from}Z"
  fi
  [ -z "$(last hidden)" ] || echo hidden-addresses
  # Silo writes the refused password first, then the request. Older versions only write that.
  wrong=$(last wrong)
  if [ -n "$wrong" ]; then
    before=$(date -u -d "@$(($(date -u -d "$(echo "$wrong" | tr T ' ')" +%s) - 60))" +%Y-%m-%dT%H:%M:%S)
    refused=$(last refused)
    if [ -z "$refused" ] || older "$refused" "$before"; then echo other-apps; fi
  fi
}

if [ $# -gt 0 ]; then
  state=$(mktemp -d)
  trap 'rm -rf "$state"' EXIT
else
  mkdir -p "$state"
fi
if [ "${1-}" = explain ]; then
  cat > "$state/lines"
  explain "$state/lines"
  exit
fi
for file in /silo/scenarios/*.yaml; do grep -v '^capacity:' "$file" > "$state/rule-${file##*/}"; done

if [ "${1-}" = now ]; then
  check_rules
  check_own_settings
  try_guessing
  exit
fi

# Every hour, and when the allowlist or a rule changed.
tried=$(cat "$state/tried" 2>/dev/null)
due=$(($(date +%s) / 3600))$(cat /etc/crowdsec/parsers/s02-enrich/*.yaml "$rules"/silo-*.yaml 2>/dev/null | cksum)
if [ "$tried" != "$due" ]; then
  try_guessing > "$state/guessing"
  grep -q not-tried "$state/guessing" || echo "$due" > "$state/tried"
fi
{
  if check_container; then check_log; fi
  check_rules
  cat "$state/guessing"
  check_api
  check_own_settings
} > "$state/found"
cp "$state/found" /settings/problems.new
mv /settings/problems.new /settings/problems
