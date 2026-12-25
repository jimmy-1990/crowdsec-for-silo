#!/bin/sh
set -eu
nft -f /etc/ipv6.nft
exec /usr/local/bin/crowdsec-firewall-bouncer -c /etc/bouncer.yaml
