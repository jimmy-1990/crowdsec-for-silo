#!/bin/sh
# Prints the licenses of everything that ends up in the plugin.
set -eu
echo "This plugin contains the software below. Its source code is at the address and version given."
echo "It also contains Go's standard library (https://go.dev), under the same license as golang.org/x/sys."
print() {
  printf '\n==== %s ====\n\n' "$1"
  cat "$2"/LICENSE*
  for extra in "$2"/NOTICE*; do [ ! -f "$extra" ] || { echo; cat "$extra"; }; done
}
GOOS=linux go list -deps -f '{{with .Module}}{{if .Version}}{{.Path}} {{.Version}}	{{.Dir}}{{end}}{{end}}' . | sort -u |
  while IFS="$(printf '\t')" read -r module dir; do print "$module" "$dir"; done
