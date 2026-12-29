# Development

## What's where

| Folder | What it is |
|---|---|
| `crowdsec/` | The rules, and how CrowdSec reads Silo's log |
| `bouncer/` | The image of the bouncer, which does the blocking |
| `helper/` | What the Silo plugin talks to |
| `plugin/` | The Silo plugin |
| `proxy/` | For reverse proxies: an exception if they run their own CrowdSec, and services that block bans and blocklists without Docker |
| `test/` | The tests |

## Tested

On every push to `main` and every pull request:

- **Detection**, with made-up log lines: fast guessing (text and JSON logs) and slow guessing get
  banned, for IPv6 also when spread over a `/64`. Staying under either limit, successful sign-ins,
  expired tokens, LAN and allowlisted addresses, and an injected address do not. The same for wrong
  passwords in Jellyfin and Audiobookshelf apps, and one that Silo logs twice counts once.
- **The exception for a proxy's own CrowdSec**, with CrowdSec's rules for nginx: normal use isn't banned,
  wrong passwords and scanners still are.
- **`setup.sh`, `update.sh` and `check.sh`.**
- **Finding problems in a setup**, by causing each one on purpose.
- **The whole install**, on a fresh Docker host next to a stand-in for Silo, then guessing from
  outside over IPv4 and IPv6. The guesser gets blocked, on Docker's published ports and on the host's
  own, while others still get through. Unbanning and stopping the bouncer let them back in.
- **Blocking at a reverse proxy on another machine**, the same way, with nginx. Also with a blocklist, and
  on Debian 12 without Docker, on two networks at the same time, and with a network that comes up late.
- **Loading blocklists into the firewall**, next to Silo and at a proxy: big ones, too little memory, and a
  proxy that can't reach Silo's machine. Also that it notes who was blocked.
- **The plugin and its helper**, with a real CrowdSec.
- Detection and the whole install also on arm64, but not the plugin.

By hand:

- About 100,000 real Silo request lines: the text pattern matched every one.
- Setup, detection and `check.sh` on a real Silo server.
- What a real Silo server logs for a wrong password in its own, a Jellyfin and an Audiobookshelf app.
- Over IPv4 with a real Silo server: blocking and unblocking on its published port, and at an Apache
  reverse proxy on another machine, without Docker there. That proxy also blocks a blocklist.
- Bans at two proxies at the same time, one in the home network and one over Tailscale.
- The plugin in a real Silo server.

Not tested: blocking over IPv6 with a real Silo server, the plugin on arm64, and JSON logs from a real
server.

## Run the tests

```sh
python3 test/setup_test.py
python3 test/run.py
python3 test/problems_test.py
python3 test/proxy_test.py
python3 test/blocklist_test.py
python3 test/check_test.py
python3 test/install_test.py
make -C plugin test e2e build
```

The first seven need Python 3.9 or newer, and all but the first need Docker. They use temporary
containers and leave your firewall's own rules alone. The install test runs privileged containers. The
sign-in cases are in `test/lines.py`.

The last line is for the plugin and its helper, and needs Go. The `e2e` part starts the plugin the way
Silo does, next to the helper and a real CrowdSec container.

## Images

GitHub Actions builds the images of the bouncer and the helper from their folders, for amd64 and arm64,
and publishes them. Their tags contain a checksum of the files they're built from. After changing those
files, run `.github/images.sh update`, which puts the new tags into `docker-compose.yml`. A test fails
until they fit.

To use images that you built yourself, run `docker compose up -d --build` after `setup.sh` and after
each update, with `--profile enforce` before `up` if blocking is on.

## Licenses

This repository is MIT. It bundles no third-party code.

The released plugin files contain other open source software, listed in `THIRD_PARTY_LICENSES.txt` next
to them. So do the two images that this repository publishes, which are based on Alpine Linux:

- The bouncer's has CrowdSec's firewall bouncer and nftables
  ([list](../bouncer/THIRD_PARTY_LICENSES.txt)).
- The helper's has CrowdSec's `cscli` and yq ([list](../helper/THIRD_PARTY_LICENSES.txt)).

The lists are also in the images.

The other images are downloaded from their publishers when you install: CrowdSec is MIT,
docker-socket-proxy is Apache-2.0. The community blocklist belongs to CrowdSec and comes under their
terms; this repository does not redistribute it.

CrowdSec and Silo are trademarks of their respective owners.
