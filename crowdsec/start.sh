#!/bin/sh
# Starts CrowdSec with the limits from the Silo plugin's page, and applies new ones while it
# runs. The page's helper writes them to /settings/limits. Without that file, the rules and
# CrowdSec's 4 hours apply as they are.
set -u
limits=/settings/limits
rules=/etc/crowdsec/scenarios
profiles=/etc/crowdsec/profiles.yaml.local
marker="# Written by crowdsec-for-silo"

limit() { sed -n "s/^$1=\([0-9]\{1,8\}\)$/\1/p" /tmp/limits; }

apply() {
  cat "$limits" > /tmp/limits 2>/dev/null
  attempts=$(limit attempts) seconds=$(limit seconds)
  mkdir -p "$rules"
  cp /silo/scenarios/*.yaml "$rules/"
  [ -z "$attempts" ] || sed -i "s/^capacity: .*/capacity: $((attempts - 1))/" "$rules/silo-bf.yaml"
  if [ -e "$profiles" ] && ! grep -qF "$marker" "$profiles"; then
    echo "$profiles isn't from crowdsec-for-silo, so the ban length from the plugin isn't used"
    seconds=
  elif [ -z "$seconds" ]; then
    rm -f "$profiles"
  else
    echo "$marker" > "$profiles"
    for scope in Ip Range; do
      cat >> "$profiles" <<P
---
name: silo_$scope
filters:
  - Alert.Remediation == true && Alert.GetScope() == "$scope" && Alert.GetScenario() startsWith "local/silo-"
decisions:
  - type: ban
    duration: ${seconds}s
on_success: break
P
    done
  fi
}

# What applies now, for the page.
report() {
  capacity=$(sed -n 's/^capacity: *\([0-9]*\).*/\1/p' "$rules/silo-bf.yaml" | head -n 1)
  printf 'attempts=%s\nseconds=%s\n' "$((capacity + 1))" "${seconds:-14400}" > /settings/applied.new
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
