#!/bin/sh
# For maintaining the images that this repository publishes, for the bouncer and the plugin's
# helper. Their tags contain a checksum of what goes into them, so that changed files never
# run in an old image.
#
#   .github/images.sh update          use the right tags. Run this after changing a file in
#                                     bouncer/ or helper/, or CrowdSec's version in
#                                     docker-compose.yml. That one needs Docker and Go.
#   .github/images.sh update v0.0.99  first switch to that version of CrowdSec's bouncer.
#                                     Needs Go.
#   .github/images.sh tag bouncer     print the tag that belongs to the files in bouncer/
#   .github/images.sh tag helper      the same for helper/
set -eu
export LC_ALL=C # for the order of the files
cd "$(dirname "$0")/.."
upstream=https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download

usage() { sed -n '2,/^set/s/^# \{0,1\}//p' .github/images.sh >&2; exit 2; }

tag() (
  cd "$1"
  version=$(sed -n 's/^ARG VERSION=//p; s/^ARG CROWDSEC=.*://p' Dockerfile)
  # Everything that's copied from the folder.
  # shellcheck disable=SC2046 # one argument for each file
  set -- Dockerfile $(sed -n 's/^COPY \([^-].*\) [^ ]*$/\1/p' Dockerfile)
  sum=$(for file; do case "$file" in *_test.go) ;; *) cat "$file" ;; esac; done | sha256sum | cut -c 1-12)
  echo "$version-$sum"
)

# Prints the licenses of everything that's in these programs, as Go lists it.
licenses() {
  echo "This image contains $1. These programs contain the software below."
  shift
  echo "Its source code is at the address and version given. They also contain Go's standard library"
  echo "(https://go.dev), under the same license as golang.org/x/sys."
  echo
  echo "The rest of the image is Alpine Linux and its packages. Their licenses and source code are at"
  echo "https://pkgs.alpinelinux.org. To list a package's license: apk info --license busybox"
  for program; do
    go version -m "$program" > "$temp/build"
    # A line with => names what was used instead of the module above it.
    awk '$1 == "=>" { last = "" } last { print last } { last = "" }
      $1 == "mod" || $1 == "dep" || $1 == "=>" { sub(/\+dirty$/, "", $3); last = $2 "@" $3 } END { if (last) print last }' "$temp/build"
  done | sort -u > "$temp/modules"
  [ -s "$temp/modules" ] || { echo "no modules found" >&2; exit 1; }
  rm -rf "$temp/texts"
  mkdir "$temp/texts"
  while read -r module; do
    # Not in this folder, where Go could find a go.mod that has nothing to do with it.
    folder=$(cd "$temp" && go mod download -json "$module" < /dev/null | sed -n 's/^\t"Dir": "\(.*\)",\{0,1\}$/\1/p')
    find "$folder" -maxdepth 1 -type f ! -name '*.go' \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) | sort |
      while read -r file; do echo; cat "$file"; done > "$temp/text"
    [ -s "$temp/text" ] || { echo "no license found for $module" >&2; exit 1; }
    sum=$(sha256sum "$temp/text" | cut -d ' ' -f 1)
    cp "$temp/text" "$temp/texts/$sum"
    echo "$module" >> "$temp/texts/$sum.modules"
  done < "$temp/modules"
  # Many have the same text.
  for modules in "$temp"/texts/*.modules; do
    printf '\n'
    sed 's/^/==== /' "$modules"
    cat "${modules%.modules}"
  done
}

case "${1-}" in
  tag)
    case "${2-}" in bouncer|helper) tag "$2" ;; *) usage ;; esac
    ;;
  update)
    temp=$(mktemp -d)
    trap 'rm -rf "$temp"' EXIT
    if [ -n "${2-}" ]; then
      for arch in amd64 arm64; do
        curl -fsSL -o "$temp/$arch.tgz" "$upstream/$2/crowdsec-firewall-bouncer-linux-$arch.tgz"
        sum=$(sha256sum "$temp/$arch.tgz" | cut -d ' ' -f 1)
        sed -i "s/^\( *$arch) sum=\)[0-9a-f]*/\1$sum/" bouncer/Dockerfile
      done
      sed -i "s/^ARG VERSION=.*/ARG VERSION=$2/" bouncer/Dockerfile
      tar xzf "$temp/amd64.tgz" -C "$temp"
      licenses "CrowdSec's firewall bouncer" "$temp/crowdsec-firewall-bouncer-$2/crowdsec-firewall-bouncer" > "$temp/licenses"
      cp "$temp/licenses" bouncer/THIRD_PARTY_LICENSES.txt
    fi
    crowdsec=$(sed -n 's/^ *image: \(crowdsecurity\/crowdsec:.*\)/\1/p' docker-compose.yml)
    if ! grep -qx "ARG CROWDSEC=$crowdsec" helper/Dockerfile || [ ! -e helper/THIRD_PARTY_LICENSES.txt ]; then
      docker pull -q "$crowdsec"
      container=$(docker create "$crowdsec")
      docker cp "$container:/usr/local/bin/cscli" "$temp"
      docker cp "$container:/usr/local/bin/yq" "$temp"
      docker rm "$container" > /dev/null
      licenses "crowdsec-for-silo's helper, CrowdSec's cscli and yq" "$temp/cscli" "$temp/yq" > "$temp/licenses"
      cp "$temp/licenses" helper/THIRD_PARTY_LICENSES.txt
      sed -i "s#^ARG CROWDSEC=.*#ARG CROWDSEC=$crowdsec#" helper/Dockerfile
    fi
    for name in bouncer helper; do
      sed -i "s#^\( *image: ghcr.io/.*-$name:\).*#\1$(tag $name)#" docker-compose.yml bouncer/docker-compose.yml
    done
    grep 'image: ghcr.io' docker-compose.yml
    ;;
  *) usage ;;
esac
