#!/bin/sh
# Blocks everything on the blocklists from the Silo plugin's page, or stops that:
#
#   blocklist.sh load
#   blocklist.sh unload
#
# The helper writes them to /settings/blocklist, sorted and without overlaps, and without
# anyone who's never banned: a first line that only this file has, then one address or range
# per line. They don't go through CrowdSec: it's slow with this many, its bouncer can't block
# ranges, and it can miss that an address was removed.
set -eu
list=/settings/blocklist
temp=/tmp/blocklist
name=silo-blocklists

table_exists() { nft list tables inet | grep -qxF "table inet $1"; }

remove() { if table_exists "$1"; then nft delete table inet "$1"; fi; }

# Each part of the list gets its own set. One big set needs far more memory while it loads.
# This only takes lines that look like addresses, so the list can't contain other commands.
add_sets() { # 4 or 6, and the format of a line
  grep -E "$2" "$list" | split -l 50000 - "$temp/$1" || true
  for part in "$temp/$1"*; do
    [ -s "$part" ] || continue
    sets=$((sets + 1))
    {
      printf 'table inet %s {\nset s%s {\ntype ipv%s_addr\nflags interval\nelements = {\n' "$new" "$sets" "$1"
      sed 's/$/,/' "$part"
      printf '}\n}\n}\n'
    } | nft -f -
    case "$1" in 4) match="ip saddr" ;; *) match="ip6 saddr" ;; esac
    echo "$match @s$sets counter drop" >> "$temp/rules"
  done
}

load() {
  rm -rf "$temp"
  mkdir "$temp"
  new=$name-a old=$name-b sets=0
  if table_exists "$new"; then new=$name-b old=$name-a; fi
  remove "$new"
  trap 'remove "$new"' EXIT # if this fails
  nft add table inet "$new"
  : > "$temp/rules"
  add_sets 4 '^[0-9.]+(-[0-9.]+)?$'
  add_sets 6 '^[0-9a-f:]*:[0-9a-f:]*(-[0-9a-f:]+)?$'
  # Nothing is blocked until here, and the old list goes at the same moment. Only new
  # connections are blocked, so this machine can still get answers from any address.
  {
    echo "table inet $new {"
    for hook in input forward; do
      printf 'chain %s {\ntype filter hook %s priority -10; policy accept;\nct state established,related return\n' "$hook" "$hook"
      cat "$temp/rules"
      echo "}"
    done
    echo "}"
    if table_exists "$old"; then echo "delete table inet $old"; fi
  } | nft -f -
  trap - EXIT
  rm -rf "$temp"
}

case "${1-}" in
  load) load ;;
  unload) remove "$name-a"; remove "$name-b"; rm -rf "$temp" ;;
  *) sed -n '2,/^set/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
