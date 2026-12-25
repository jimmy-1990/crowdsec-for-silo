#!/bin/sh
# Gives cscli its own login and settings, because CrowdSec runs in another container.
set -eu
umask 077
# Before CrowdSec answers, its database may not be ready.
until wget -q -T 5 -O /dev/null http://crowdsec:8080/health 2>/dev/null; do sleep 2; done
cscli machines add silo-helper --auto --force -f /tmp/login.yaml -u http://crowdsec:8080 >/dev/null
yq '.api.client.credentials_path = "/tmp/login.yaml"' /etc/crowdsec/config.yaml > /tmp/config.yaml
exec helper
