#!/bin/sh
# Starts CrowdSec with the limits from the Silo plugin's page, and applies new ones while it
# runs. The page's helper writes them to /settings/limits. Without that file, the rules and
# CrowdSec's 4 hours apply as they are.
# Also turns sharing with CrowdSec's central service on and off, which the helper asks for in
# /settings/sharing. Without that file, .env decides.
# Also looks up the address of whoever has the page open, because Silo doesn't tell plugins, and
# lists which containers use this machine's ports. problems.sh looks for problems every minute.
set -u
limits=/settings/limits
rules=/etc/crowdsec/scenarios
profiles=/etc/crowdsec/profiles.yaml.local
config=/etc/crowdsec/config.yaml.local
wanted=/settings/wanted
found=/settings/found
containers=/settings/containers
sharing=/settings/sharing   # on or off, what the plugin wants
shared=/settings/shared     # on or off, what it is now
from_env=/settings/from-env # on or off, what .env said when CrowdSec last started
main_config=/etc/crowdsec/config.yaml
credentials=/etc/crowdsec/online_api_credentials.yaml
marker="# Written by crowdsec-for-silo"

limit() { sed -n "s/^$1=\([0-9]\{1,10\}\)$/\1/p" /tmp/limits; }

ours() { [ ! -e "$1" ] || grep -qF "$marker" "$1"; }

# Bans from the rules, for one kind of address: Ip, or Range for IPv6.
profile() {
  suffix=
  [ "$1" = Ip ] || suffix=-ipv6
  from="Alert.Remediation == true && Alert.GetScope() == \"$1\" && Alert.GetScenario() startsWith \"local/silo-\""
  longer=
  if [ -n "$second" ]; then
    # One attack can break both rules. As long as a ban runs, there's no second one, so that
    # the next attack isn't the third.
    cat <<P
---
name: silo_${1}_already
filters:
  - >-
    $from
    && GetActiveDecisionsCount(Alert.GetValue(), "local/silo-bf$suffix")
    + GetActiveDecisionsCount(Alert.GetValue(), "local/silo-slow-bf$suffix") > 0
on_success: break
P
    # How often this address was banned since this was turned on. If both rules were broken at
    # the same moment, that's still one ban, so this takes the higher count, not the sum. When
    # the page's helper unbans someone, it adds an entry that takes the ban off the count.
    longer="duration_expr: >-
  let since = (now() - date(\"$(date -u -d "@$since" +%Y-%m-%dT%H:%M:%SZ)\")).String();
  let before = max(GetDecisionsSinceCount(Alert.GetValue(), since, \"local/silo-bf$suffix\"),
  GetDecisionsSinceCount(Alert.GetValue(), since, \"local/silo-slow-bf$suffix\"))
  - GetDecisionsSinceCount(Alert.GetValue(), since, \"Unbanned in Silo\");
  before < 1 ? \"${seconds}s\" : before == 1 ? \"${second}s\" : \"${third}s\""
  fi
  cat <<P
---
name: silo_$1
filters:
  - >-
    $from
decisions:
  - type: ban
    duration: ${seconds}s
$longer
on_success: break
P
}

apply() {
  cat "$limits" > /tmp/limits 2>/dev/null
  attempts=$(limit attempts) slow=$(limit slow) seconds=$(limit seconds)
  second=$(limit second) third=$(limit third) since=$(limit since)
  mkdir -p "$rules"
  cp /silo/scenarios/*.yaml "$rules/"
  [ -z "$attempts" ] || sed -i "s/^capacity: .*/capacity: $((attempts - 1))/" "$rules/silo-bf.yaml"
  [ -z "$slow" ] || sed -i "s/^capacity: .*/capacity: $slow/" "$rules/silo-slow-bf.yaml"
  [ -n "$seconds" ] && [ -n "$third" ] && [ -n "$since" ] || second=
  if ! ours "$profiles"; then
    echo "$profiles isn't from crowdsec-for-silo, so the ban length from the plugin isn't used"
    seconds= second=
  elif [ -z "$seconds" ]; then
    rm -f "$profiles"
  else
    { echo "$marker"; profile Ip; profile Range; } > "$profiles"
  fi
  # CrowdSec forgets bans after 7 days, or when they end if they're longer. That's too soon to
  # recognize someone who comes back.
  if ! ours "$config"; then
    [ -z "$second" ] || echo "$config isn't from crowdsec-for-silo, so earlier bans may be forgotten after 7 days"
  elif [ -n "$second" ]; then
    printf '%s\ndb_config:\n  flush:\n    max_age: 30d\n' "$marker" > "$config"
  else
    rm -f "$config"
  fi
}

capacity() { sed -n 's/^capacity: *\([0-9]*\).*/\1/p' "$rules/$1.yaml" | head -n 1; }

# What applies now, for the page. attempts is the wrong password that leads to a ban, slow is
# how many are still fine.
report() {
  {
    printf 'attempts=%s\nseconds=%s\nslow=%s\n' "$(($(capacity silo-bf) + 1))" "${seconds:-14400}" "$(capacity silo-slow-bf)"
    [ -z "$second" ] || printf 'second=%s\nthird=%s\nsince=%s\n' "$second" "$third" "$since"
  } > /settings/applied.new
  mv /settings/applied.new /settings/applied
}

# The plugin's choice stays until someone changes .env. Then that's the newer one.
choose_sharing() {
  case "$(echo "${DISABLE_ONLINE_API:-false}" | tr '[:upper:]' '[:lower:]')" in
    true) now=off ;;
    *) now=on ;;
  esac
  [ "$(cat "$from_env" 2>/dev/null)" = "$now" ] || rm -f "$sharing"
  echo "$now" > "$from_env"
  case "$(cat "$sharing" 2>/dev/null)" in
    on) now=on DISABLE_ONLINE_API=false ;;
    off) now=off DISABLE_ONLINE_API=true ;;
  esac
  export DISABLE_ONLINE_API
  echo "$now" > "$shared"
}

# Changes CrowdSec's settings, but doesn't make it read them. It would end if it had to share
# without being registered, so that comes first.
switch_sharing() {
  if [ "$1" = on ]; then
    c=$credentials yq '.api.server.online_client = {"credentials_path": strenv(c)}' "$main_config" > /tmp/online.yaml || return 1
    # The helper waits 8 seconds. An earlier registration is used again if it's still good.
    code=1
    if grep -q '^login: .' "$credentials" 2>/dev/null; then
      timeout 4 cscli -c /tmp/online.yaml capi status >/dev/null 2>&1
      code=$?
    fi
    case $code in
      0) ;;
      124 | 143) return 1 ;; # no answer in time
      *) timeout 4 cscli -c /tmp/online.yaml capi register >/dev/null || return 1 ;;
    esac
  else
    yq 'del(.api.server.online_client)' "$main_config" > /tmp/online.yaml || return 1
  fi
  cat /tmp/online.yaml > "$main_config"
}

# Finds the address that Silo logged for one request of the page. The helper can't do that,
# because it has no access to Docker. Silo makes up the request's ID, so nobody else can have
# a line with the same one.
find_visitor() {
  id=$(cat "$wanted")
  rm -f "$wanted"
  case "$id" in '' | *[!A-Za-z0-9_-]*) return ;; esac
  from=$(($(date +%s) - 60)) address=
  for _ in 1 2 3; do # Silo writes the line after it has answered
    # Docker puts 8 bytes before each line, which can make grep skip it, so tr removes them.
    # The first client_ip is Silo's own. What comes after it can be from the visitor.
    address=$(wget -q -T 2 -O - "http://socket-proxy:2375/containers/$SILO_CONTAINER/logs?stdout=1&stderr=1&since=$from" 2>/dev/null |
      tr -cd '\n -~' | grep -F 'apiv2 request"' | grep -F -e " request_id=$id " -e "\"request_id\":\"$id\"" | head -n 1 |
      grep -oE 'client_ip(=|":")[0-9A-Fa-f.:]+' | head -n 1 | sed 's/^client_ip[=":]*//')
    [ -z "$address" ] || break
    sleep 1
  done
  echo "$id $address" > "$found.new"
  mv "$found.new" "$found"
}

# Only what the page needs. Docker's answer has far more, such as every container's labels.
list_containers() {
  wget -q -T 5 -O - http://socket-proxy:2375/containers/json 2>/dev/null |
    yq -p json -o json -I 0 '[.[] | {"id": .Id, "name": .Names[0], "ports": [.Ports[] | select(.PublicPort) |
      {"address": .IP, "port": .PublicPort, "protocol": .Type}]}]' > "$containers.new" 2>/dev/null &&
    mv "$containers.new" "$containers"
}

apply
report
choose_sharing
forget=yes # the community blocklist, if sharing is off. Otherwise it would stay for days.
seconds_left=0
# CrowdSec reads its settings again on this signal. While it starts, the signal would end it.
while sleep 1; do
  [ ! -e "$wanted" ] || find_visitor
  if [ "$seconds_left" -gt 0 ]; then
    seconds_left=$((seconds_left - 1))
  else
    list_containers
    seconds_left=60
  fi
  new_limits= want=$(cat "$sharing" 2>/dev/null)
  [ ! -e "$limits" ] || cmp -s "$limits" /tmp/limits || new_limits=yes
  case "$want" in on | off) ;; *) want=$now ;; esac
  [ -n "$new_limits$forget" ] || [ "$want" != "$now" ] || continue
  wget -q -T 5 -O /dev/null http://127.0.0.1:8080/health 2>/dev/null || continue
  if [ "$want" != "$now" ]; then
    if switch_sharing "$want"; then
      now=$want forget=yes
    else
      echo "Couldn't turn sharing $want"
      echo "$now" > "$sharing" # tells the helper
      want=
    fi
  fi
  if [ -n "$new_limits" ] || [ "$(cat "$shared")" != "$now" ]; then
    [ -z "$new_limits" ] || apply
    echo "The settings changed, reloading"
    kill -HUP 1
    sleep 2
    report
    echo "$now" > "$shared"
  elif [ "$now" = on ] || cscli decisions delete --origin CAPI >/dev/null 2>&1; then
    forget=
  fi
done &
rm -f /settings/problems
while sleep 5; do
  wget -q -T 5 -O /dev/null http://127.0.0.1:8080/health 2>/dev/null || continue
  sh /silo/problems.sh
  sleep 55
done &
exec /docker_start.sh
