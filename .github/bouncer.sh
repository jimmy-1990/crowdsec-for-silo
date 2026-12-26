#!/bin/sh
# For maintaining the bouncer image. Its tag contains a checksum of what goes into it, so
# that a changed bouncer never runs an old image.
#
#   .github/bouncer.sh tag             print the tag that belongs to the files in bouncer/
#   .github/bouncer.sh update          use that tag, after changing one of them
#   .github/bouncer.sh update v0.0.99  first switch to that version of CrowdSec's bouncer.
#                                      Needs Go, for the licenses.
set -eu
cd "$(dirname "$0")/../bouncer"
usage() { sed -n '2,/^set/s/^# \{0,1\}//p' ../.github/bouncer.sh >&2; exit 2; }
upstream=https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download

tag() {
  # shellcheck disable=SC2046 # one argument for each file
  sum=$(cat Dockerfile $(sed -n 's/^COPY \([^ ]*\) .*/\1/p' Dockerfile) | sha256sum | cut -c 1-12)
  echo "$(sed -n 's/^ARG VERSION=//p' Dockerfile)-$sum"
}

# Everything that's in the program, as Go lists it.
licenses() {
  echo "This image contains CrowdSec's firewall bouncer, which contains the software below. Its source"
  echo "code is at the address and version given. The bouncer also contains Go's standard library"
  echo "(https://go.dev), under the same license as golang.org/x/sys."
  echo
  echo "The rest of the image is Alpine Linux and its packages, such as nftables. Their licenses and"
  echo "source code are at https://pkgs.alpinelinux.org. To see one: apk info --license nftables"
  go version -m "$1" | awk '$1 == "mod" || $1 == "dep" { print $2 "@" $3 }' > "$temp/modules"
  [ -s "$temp/modules" ] || { echo "no modules found in $1" >&2; exit 1; }
  while read -r module; do
    # Not in this folder, where Go could find a go.mod that has nothing to do with it.
    folder=$(cd "$temp" && go mod download -json "$module" < /dev/null | sed -n 's/^\t"Dir": "\(.*\)",\{0,1\}$/\1/p')
    printf '\n==== %s ====\n' "$module"
    found=
    for file in "$folder"/LICENSE* "$folder"/license.md "$folder"/NOTICE*; do
      [ -f "$file" ] || continue
      found=yes
      echo
      cat "$file"
    done
    [ -n "$found" ] || { echo "no license found for $module" >&2; exit 1; }
  done < "$temp/modules"
}

case "${1-}" in
  tag) tag ;;
  update)
    if [ -n "${2-}" ]; then
      temp=$(mktemp -d)
      trap 'rm -rf "$temp"' EXIT
      for arch in amd64 arm64; do
        curl -fsSL -o "$temp/$arch.tgz" "$upstream/$2/crowdsec-firewall-bouncer-linux-$arch.tgz"
        sum=$(sha256sum "$temp/$arch.tgz" | cut -d ' ' -f 1)
        sed -i "s/^\( *$arch) sum=\)[0-9a-f]*/\1$sum/" Dockerfile
      done
      sed -i "s/^ARG VERSION=.*/ARG VERSION=$2/" Dockerfile
      tar xzf "$temp/amd64.tgz" -C "$temp"
      licenses "$temp/crowdsec-firewall-bouncer-$2/crowdsec-firewall-bouncer" > "$temp/licenses"
      cp "$temp/licenses" THIRD_PARTY_LICENSES.txt
    fi
    sed -i "s#^\( *image: ghcr.io/.*-bouncer:\).*#\1$(tag)#" docker-compose.yml ../docker-compose.yml
    grep -H 'bouncer:v' docker-compose.yml ../docker-compose.yml
    ;;
  *) usage ;;
esac
