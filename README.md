# crowdsec-for-silo

Runs [CrowdSec](https://www.crowdsec.net) next to a [Silo](https://siloserver.org)
server in Docker. It reads Silo's log, spots password guessing, and can block the
address at the host firewall.

Silo already limits how fast anyone can try to sign in, and locks a username for 15
minutes after 10 different wrong passwords. This adds blocking the address itself, so
it can't move on to other usernames or services.

Unofficial. Not affiliated with or endorsed by CrowdSec or Silo Media L.L.C.

## Install

You need Linux, Git, Docker with the Compose plugin, and Silo running in Docker on the
same machine.

```sh
git clone https://github.com/jimmy-1990/crowdsec-for-silo.git
cd crowdsec-for-silo
./setup.sh
```

`setup.sh` finds Silo, starts CrowdSec, and asks you to sign in once with a wrong password.
That shows whether detection works, and which address Silo sees for you, so that you can't
lock yourself out. Then it asks whether to turn on blocking. Until you say yes, it only
detects and blocks nothing. It also asks whether you want to
[see all this inside Silo](#see-it-inside-silo).

If people reach Silo through a reverse proxy on another machine, say no to blocking and
[block there instead](#block-at-a-reverse-proxy).

You can run `./setup.sh` again at any time, for example to turn on blocking later. It never
overwrites your settings, which are in `.env` and `crowdsec/parsers/silo-allowlist.yaml`.
`./setup.sh --help` lists options for running it without questions.

To check everything again later, run `./check.sh`. It checks that CrowdSec is reading the
right container, that it understands Silo's sign-in lines, that Silo sees
[visitors' real addresses](#real-addresses), and that the bouncer, which does the blocking,
is connected if blocking is on.

You can also do the next three inside Silo, with [the plugin](#see-it-inside-silo).

Never ban another address: add it to `crowdsec/parsers/silo-allowlist.yaml`, then run
`docker compose restart crowdsec`. For IPv6, add the whole `/64` under `cidr`.

Unban someone: `docker compose exec crowdsec cscli decisions delete --ip 203.0.113.10`

Stop blocking: `docker compose --profile enforce stop bouncer`. To start it again, run
`./setup.sh --block`.

See what was detected: `docker compose exec crowdsec cscli alerts list`

## Update or remove

To update, run `./update.sh` in the `crowdsec-for-silo` folder. It gets the newest version,
restarts what's needed, and checks that everything still works. What changed is in
[CHANGELOG.md](CHANGELOG.md).

To remove everything, including the ban list, run
`docker compose --profile "*" down -v`, then delete the folder. If blocking was on,
an empty firewall table, `crowdsec6-silo`, stays until the next reboot. It blocks nothing.

## Keep checking

A Silo update could change its log format, and detection would stop without an error.
Run the check every day so you find out. With `--quiet` it prints only problems, and it
exits with 1 if something is broken. For cron, with your own path:

```
0 9 * * * /path/to/crowdsec-for-silo/check.sh --quiet
```

Cron only tells you if it can send mail. Otherwise, run it from a monitoring tool.

In Silo's log settings, keep the level at info or debug, and keep `apiv2` and
`apiv2 request` off the quiet list. Either setting can hide the lines this depends on.

## Block at a reverse proxy

If people reach Silo through a reverse proxy on another machine, the Silo machine's
firewall only sees the proxy, so the ban has to happen on the proxy. CrowdSec stays next
to Silo, and only the bouncer runs on the proxy, which needs Linux and Docker with the
Compose plugin.

The two machines need a private network between them, such as your LAN or a VPN. The
connection between them isn't encrypted, so never run it over the open internet.

Silo's trusted proxies setting must include the proxy. Without it, Silo logs the proxy's
address for everyone, and guessing isn't detected.

On the Silo machine:

1. Add the proxy's address to `crowdsec/parsers/silo-allowlist.yaml`. A ban on the proxy
   itself would cut off everyone.
2. In `.env`, set `LAPI_ADDRESS` to this machine's own address on the private network,
   then run `docker compose up -d`, with `--profile enforce` before `up` if blocking is on
   here too. If `LAPI_ADDRESS` isn't in there yet, add it.
3. Make a key for the proxy: `docker compose exec crowdsec cscli bouncers add proxy`

Copy the `bouncer` folder to the proxy. In that folder:

```sh
cp .env.example .env
chmod 600 .env                  # then fill in the address and the key
docker compose up -d
```

Back on the Silo machine, `./check.sh` shows whether the proxy's bouncer is connected.

For more than one proxy, give each its own name and key. To revoke a key, run
`docker compose exec crowdsec cscli bouncers delete proxy`, and stop the bouncer on the
proxy with `docker compose down`.

If `LAPI_ADDRESS` belongs to a VPN, the VPN has to be up before Docker starts.

If visitors come through Cloudflare's proxy or a tunnel, the proxy's firewall doesn't see
their addresses either, so this can't block them.

## See it inside Silo

An optional Silo plugin adds an admin page. It shows whether CrowdSec is reading Silo's log,
whether blocking is on, here and at a reverse proxy, what was detected recently, and who is
banned, why, and for how long.

If you allow changes, you can also do these there. They work right away, without a restart:

- Unban someone, or ban an address.
- Choose addresses that are never banned.
- Set how many wrong passwords lead to a ban, and how long it lasts.
- Turn blocking on this machine on and off.

Everyone who is an admin in Silo can then do that. `setup.sh` asks about it. To change it
later, run `./setup.sh --changes yes` or `./setup.sh --changes no`. The connection code
stays the same.

Say yes to the plugin in `setup.sh`, and it prints a connection code. If you said no before,
lose the code, or change `HELPER_ADDRESS` or `HELPER_PORT` in `.env`, run
`./setup.sh --plugin`.

Then in Silo:

1. In the admin area, open Plugins, then Catalog. Under "Repositories", choose "Add
   repository", enter `crowdsec-for-silo` as the name and this as the address:

   ```
   https://github.com/jimmy-1990/crowdsec-for-silo/releases/latest/download/catalog.json
   ```
2. "CrowdSec status" now shows under "Other sources". Install it. Silo calls it an external
   source because it isn't in Silo's own catalog.
3. Open the plugin and paste the connection code.
   Choose "Check connection" before you save: Silo saves settings that don't work, too.

The page is in the admin menu, under "Plugin apps".

- It lists the bans from the rules here and the ones you added by hand, not the community
  blocklist, which holds thousands of addresses.
- Addresses from `silo-allowlist.yaml` are listed too, but only that file can change them.
- It refuses to ban private addresses, ranges, and addresses that are never banned. On a
  machine where blocking is off, a ban from the page blocks nobody.
- `check.sh` checks more, such as whether Silo sees visitors' real addresses.
- The plugin asks a small helper container, which `setup.sh` starts next to CrowdSec. Silo's
  container can reach it, other machines can't. The helper can't use Docker or change the
  firewall. It answers what the page shows, and makes the changes above if you allow them.
- If you allow changes, the bouncer also runs while blocking is off, so that the page can turn
  it on. Until then, it adds nothing to the firewall.
- The connection code contains the key for that. It's also in `.env`.
- Like any Silo plugin, it runs with the same access as Silo itself.

Silo checks for a new version once a day and installs it. To be asked first, change "Update
automatically" on the plugin's page. If you installed the plugin by uploading its file, it
doesn't update: uninstall it, then follow the steps above. That clears its settings.

Did you set up the plugin with v0.1.0? It keeps showing the bans. For the rest, run
`./update.sh`, then `./setup.sh --plugin`, and paste the new code into the plugin's settings.

To remove it, uninstall it in Silo, then run `docker compose rm -sf helper` and empty
`COMPOSE_PROFILES`, `PLUGIN_KEY` and `PLUGIN_CHANGES` in `.env`. Addresses that you added on
the page stay on CrowdSec's allowlist: `docker compose exec crowdsec cscli allowlists list`

## What gets banned

| Rule | Trigger, per address |
|---|---|
| `silo-bf` | 10 failed sign-ins in quick succession |
| `silo-slow-bf` | More than 20 failures that arrive faster than one every 10 minutes |

For IPv6, `silo-bf-ipv6` and `silo-slow-bf-ipv6` do the same, but count and ban the
whole `/64`. One connection usually gets at least that many addresses, so banning just
one would be easy to get around.

Bans last 4 hours, which is CrowdSec's default. [The plugin](#see-it-inside-silo) can change
that and the limit for `silo-bf`, from 3 to 20 failed sign-ins. A household shares one public
address, or one IPv6 `/64`, so several people mistyping at once count together. Private
LAN addresses are never banned by these rules.

With the online API on, CrowdSec's community blocklist is blocked too.

## Real addresses

Detection only works if Silo's log shows the visitor's own address. If people reach your
server directly over IPv6, check this one: Docker networks have IPv6 off by default, but
published ports still accept IPv6. Docker then passes those visitors on from its own
address. That address is private, so guessing from there is never detected.

If `check.sh` tells you about this, add this to the end of Silo's own compose file (not
the one here). It needs Docker 27 or newer.

```yaml
networks:
  default:
    enable_ipv6: true
```

Then run `docker compose down` and `docker compose up -d` in Silo's folder. You don't
need this if your server has no public IPv6 address, or your router blocks incoming IPv6.

## Know before you use it

- **Blocking only works on the machine that visitors connect to.** Behind a reverse proxy
  on another machine, [block there](#block-at-a-reverse-proxy). Behind a tunnel such as
  Cloudflare Tunnel, guessing is detected but can't be blocked with this.
- A ban blocks the address from every service on the machine that blocks it, not only
  Silo. On a reverse proxy, that includes your other sites.
- Range bans you add yourself don't fully work. The bouncer
  [can't block ranges](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/396)
  and only blocks the first address, or the first `/64` for IPv6. The bans from the
  rules above aren't affected.
- Only Silo's own sign-in (API v2) is covered. Jellyfin-compatible and
  Audiobookshelf sign-ins are not.
- Silo Direct has not been tested.
- The images of the bouncer and the plugin's helper are built from the `bouncer` and `helper`
  folders by this repository's GitHub Actions. To use ones that you built yourself, run
  `docker compose up -d --build` after `setup.sh` and after each update, with
  `--profile enforce` before `up` if blocking is on.
- The Docker socket proxy is read-only, but it lets CrowdSec read container
  details, including environment variables.
- By default CrowdSec registers with its central service and may share the address,
  time and rule for attacks it sees. `setup.sh` asks about this before CrowdSec first
  starts. To turn it off later, set `DISABLE_ONLINE_API=true` in `.env`, then run
  `docker compose up -d`. You then go without the community blocklist.

## Tested

- Synthetic log lines, on every push to `main` and every pull request: fast
  guessing (text and JSON logs) and slow guessing get banned, for IPv6 also when spread
  over a `/64`. Staying under either limit, successful sign-ins, expired tokens, LAN and
  allowlisted addresses, and an injected address do not. `setup.sh`, `update.sh` and
  `check.sh` are tested there too.
- About 100,000 real Silo request lines: the text pattern matched every one.
- Setup, detection and `check.sh` on a real Silo server.
- The whole install, also on every push to `main` and every pull request: the steps
  above on a fresh Docker host next to a stand-in for Silo, then guessing from outside
  over IPv4 and IPv6. The guesser gets blocked, on Docker's published ports and on the
  host's own, while others still get through. Unbanning and stopping the bouncer let
  them back in.
- Blocking at a reverse proxy on another machine, tested the same way with nginx.
- By hand over IPv4 with a real Silo server: blocking and unblocking on its published
  port, and at an Apache reverse proxy on another machine. On that proxy, the bouncer ran
  without Docker.
- The Silo plugin: on every push to `main` and every pull request with a real CrowdSec, and
  by hand in a real Silo server.
- Detection and the whole install also run on arm64, on every push to `main` and every pull
  request, but not the plugin.
- Not tested: blocking over IPv6 with a real Silo server, the plugin on arm64, and JSON logs
  from a real server.

Run the tests yourself with `python3 test/setup_test.py`, `python3 test/run.py`,
`python3 test/check_test.py` and `python3 test/install_test.py`. They need Python 3.9 or
newer, and all but the first need Docker. They use temporary containers and leave
your firewall's own rules alone. The install test runs privileged containers.
The sign-in cases are in `test/lines.py`.

The plugin is in `plugin/` and its helper in `helper/`. They need Go:
`make -C plugin test e2e build`. The `e2e` part starts the plugin the way Silo does, next to
the helper and a real CrowdSec container.

## Licenses

This repository is MIT. It bundles no third-party code. The released plugin files contain
other open source software, listed in `THIRD_PARTY_LICENSES.txt` next to them. So do the two
images that this repository publishes, which are based on Alpine Linux. The bouncer's has
CrowdSec's firewall bouncer and nftables ([list](bouncer/THIRD_PARTY_LICENSES.txt)), and the
helper's has CrowdSec's `cscli` and yq ([list](helper/THIRD_PARTY_LICENSES.txt)). The lists are
also in the images. The other images are downloaded from their publishers when you install:
CrowdSec is MIT, docker-socket-proxy is Apache-2.0. The community blocklist belongs to CrowdSec
and comes under their terms; this repository does not redistribute it.

CrowdSec and Silo are trademarks of their respective owners.

## AI Disclosure

- Harness: Claude Code 2.1.355
- Tool(s): Claude Code
- Model(s): claude-sonnet-5-6, claude-opus-5-6
- Involvement: Fully AI-generated, human reviewed
- Adversarial review: n/a
