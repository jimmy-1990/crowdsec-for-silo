#!/bin/sh
# Starts CrowdSec with the limits from the Silo plugin's page, and applies new ones while it
# runs. The page's helper writes them to /settings/limits. Without that file, the rules and
# CrowdSec's 4 hours apply as they are.
set -u
limits=/settings/limits
rules=/etc/crowdsec/scenarios
profiles=/etc/crowdsec/profiles.yaml.local
config=/etc/crowdsec/config.yaml.local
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
  attempts=$(limit attempts) seconds=$(limit seconds)
  second=$(limit second) third=$(limit third) since=$(limit since)
  mkdir -p "$rules"
  cp /silo/scenarios/*.yaml "$rules/"
  [ -z "$attempts" ] || sed -i "s/^capacity: .*/capacity: $((attempts - 1))/" "$rules/silo-bf.yaml"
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

# What applies now, for the page.
report() {
  capacity=$(sed -n 's/^capacity: *\([0-9]*\).*/\1/p' "$rules/silo-bf.yaml" | head -n 1)
  {
    printf 'attempts=%s\nseconds=%s\n' "$((capacity + 1))" "${seconds:-14400}"
    [ -z "$second" ] || printf 'second=%s\nthird=%s\nsince=%s\n' "$second" "$third" "$since"
  } > /settings/applied.new
  mv /settings/applied.new /settings/applied
}

apply
report
# CrowdSec reads its settings again on this signal. While it starts, the signal would end it.
while sleep 1; do
  [ -e "$limits" ] || continue
  cmp -s "$limits" /tmp/limits && continue
  wget -q -T 5 -O /dev/null http://127.0.0.1:8080/health 2>/dev/null || continue
  apply
  echo "The limits changed, reloading"
  kill -HUP 1
  sleep 2
  report
done &
exec /docker_start.sh
