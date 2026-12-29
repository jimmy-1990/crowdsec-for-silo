#!/bin/sh
# Prints whom the firewall turned away in the last day, the latest first and at most 1000:
#
#   ban|list ADDRESS PACKETS SECONDS
#
# That's what blocked them, how many packets were dropped, and how long ago the last one was. For
# IPv6, the address stands for its whole /64. bans.nft and blocklist.sh make the sets that this
# reads. They start over when the bouncer does, so the helper keeps what it got from here.
set -eu
day=86400 # the timeout of the sets

seen() { nft list set "$2" "$3" "$4" 2>/dev/null | sed "s/^/$1 /" || true; }

{
  seen ban ip crowdsec-silo seen4
  seen ban ip6 crowdsec6-silo seen6
  for table in silo-blocklists-a silo-blocklists-b; do
    seen list inet "$table" seen4
    seen list inet "$table" seen6
  done
} | awk -v day="$day" '
  # 23h59m51s966ms
  function seconds(text,   n, all) {
    while (match(text, /^[0-9]+[a-z]+/)) {
      n = part = substr(text, 1, RLENGTH)
      sub(/[a-z]+/, "", n)
      sub(/[0-9]+/, "", part)
      all += n * (part == "d" ? 86400 : part == "h" ? 3600 : part == "m" ? 60 : part == "s" ? 1 : 0)
      text = substr(text, RLENGTH + 1)
    }
    return all
  }
  # One element can be on a line of its own or share it with others, and newer versions of nft
  # print its parts in another order.
  {
    by = $1
    sub(/^[a-z]+ /, "")
    if (sub(/.*elements = [{]/, "")) inside = 1
    if (!inside) next
    last = sub(/[}].*/, "")
    count = split($0, elements, ",")
    for (i = 1; i <= count; i++) {
      fields = split(elements[i], field, " ")
      if (field[1] !~ /^[0-9a-f.:]+$/) continue
      packets = left = ""
      for (j = 2; j < fields; j++) {
        if (field[j] == "packets") packets = field[j + 1]
        if (field[j] == "expires") left = field[j + 1]
      }
      if (packets > 0 && left != "") {
        ago = day - seconds(left)
        print by, field[1], packets, ago < 0 ? 0 : ago
      }
    }
    if (last) inside = 0
  }' | sort -n -k 4 | head -n 1000
