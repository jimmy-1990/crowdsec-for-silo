#!/bin/sh
# Writes which ports are open on this machine to /settings/ports, for the Silo plugin's page:
#
#   address INTERFACE ADDRESS         one of this machine's own addresses
#   port tcp|udp ADDRESS PORT GROUP   a port that something listens on
#
# GROUP is the systemd service or the container that opened it, such as
# /system.slice/ssh.service. Linux only gives a number for it, and docker-compose.yml mounts
# the folder that has the names. This can't see the programs themselves.
set -eu
groups=/groups
out=/settings/ports
{
  ip -o addr | awk '{ sub("/.*", "", $4); print "address", $2, $4 }'
  find "$groups" -type d -exec stat -c 'group %i %n' {} + 2>/dev/null || true
  ss -H -lntu --cgroup 2>/dev/null
} | awk -v groups="$groups" '
  function number(hex,   i, n) {
    for (i = 1; i <= length(hex); i++) n = n * 16 + index("0123456789abcdef", substr(hex, i, 1)) - 1
    return sprintf("%.0f", n)
  }
  $1 == "address" { print; next }
  $1 == "group" { name[$2] = substr($3, length(groups) + 1); next }
  $1 == "tcp" || $1 == "udp" {
    port = address = $5
    sub(/.*:/, "", port)
    sub(/:[^:]*$/, "", address)
    gsub(/[][]|%.*/, "", address)
    if (address == "*") address = "::"
    group = $NF
    if (sub(/^cgroup:unreachable:/, "", group)) group = name[number(group)]
    else if (!sub(/^cgroup:/, "", group)) group = ""
    print "port", $1, address, port, group
  }' > "$out.new"
mv "$out.new" "$out"
