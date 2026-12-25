# crowdsec-for-silo

Runs [CrowdSec](https://www.crowdsec.net) next to a [Silo](https://siloserver.org)
server in Docker. It reads Silo's log, spots password guessing, and can block the
address at the host firewall.

Silo already limits how fast anyone can try to sign in, and locks a username for 15
minutes after 10 different wrong passwords. This adds blocking the address itself, so
it can't move on to other usernames or services.

Unofficial. Not affiliated with or endorsed by CrowdSec or Silo Media L.L.C.

## Install

You need Linux, Docker with the Compose plugin, and Silo running in Docker on the
same machine.

```sh
./setup.sh                  # finds Silo, asks which address to never ban
docker compose up -d        # detect only, blocks nothing
```

Give `setup.sh` your home's public address when it asks, so you can't lock yourself
out. It writes `.env` and `crowdsec/parsers/silo-allowlist.yaml`, and never overwrites
them. `./setup.sh --help` lists options for running it without questions.

Sign in to Silo with a wrong password, then check that everything works:

```sh
./check.sh
```

It checks that CrowdSec is reading the right container, that it understands Silo's
sign-in lines, and that the bouncer is connected if blocking is on.

Then turn on blocking, unless people reach Silo through a reverse proxy on another
machine or a tunnel. [Blocking here can't stop those](#know-before-you-use-it).

```sh
docker compose --profile enforce up -d --build
```

Never ban another address: add it to `crowdsec/parsers/silo-allowlist.yaml`, then run
`docker compose restart crowdsec`

Unban someone: `docker compose exec crowdsec cscli decisions delete --ip 203.0.113.10`

Stop blocking: `docker compose --profile enforce stop bouncer`

See what was detected: `docker compose exec crowdsec cscli alerts list`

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

## What gets banned

| Rule | Trigger, per address |
|---|---|
| `silo-bf` | 10 failed sign-ins in quick succession |
| `silo-slow-bf` | More than 20 failures that arrive faster than one every 10 minutes |

Bans last 4 hours, which is CrowdSec's default. A household shares one public
address, so several people mistyping at once count together. Private LAN addresses
are never banned by these rules.

With the online API on, CrowdSec's community blocklist is blocked too.

## Know before you use it

- **Behind a reverse proxy on another machine, or a tunnel such as Cloudflare Tunnel,
  detection works but blocking here doesn't.** Silo logs the visitor's real address if
  its trusted proxies are set up, but this machine's firewall only sees the proxy
  connecting. Block at the proxy instead.
- A ban blocks the address from every service on the host, not only Silo.
- Only Silo's own sign-in (API v2) is covered. Jellyfin-compatible and
  Audiobookshelf sign-ins are not.
- Silo Direct has not been tested.
- The Docker socket proxy is read-only, but it lets CrowdSec read container
  details, including environment variables.
- By default CrowdSec registers with its central service and may share the address,
  time and rule for attacks it sees. Set `DISABLE_ONLINE_API=true` to turn that off
  and go without the community blocklist.

## Tested

- Synthetic log lines, on every push to `main` and every pull request: fast
  guessing (text and JSON logs, IPv4 and IPv6) and slow guessing get banned. Staying
  under either limit, successful sign-ins, expired tokens, LAN and allowlisted
  addresses, and an injected address do not. `setup.sh` and `check.sh` are tested there
  too.
- About 100,000 real Silo request lines: the text pattern matched every one.
- Setup, detection and `check.sh` on a real Silo server, without blocking.
- Blocking and unblocking on the input and forward paths, over IPv4, in isolated
  containers.
- Not tested: IPv6 blocking, arm64, and JSON logs from a real server.

Run the tests yourself with `python3 test/setup_test.py`, `python3 test/run.py` and
`python3 test/check_test.py`. They need Python 3.9 or newer, and the last two need
Docker. They use temporary containers and don't touch your firewall. The sign-in cases
are in `test/lines.py`.

## Licenses

This repository is MIT. It bundles no third-party code. The images and the bouncer
are downloaded from their publishers when you install: CrowdSec and its firewall
bouncer are MIT, docker-socket-proxy is Apache-2.0. The community blocklist belongs
to CrowdSec and comes under their terms; this repository does not redistribute it.

CrowdSec and Silo are trademarks of their respective owners.

## AI Disclosure

- Harness: Claude Code 2.1.355
- Tool(s): Claude Code
- Model(s): claude-sonnet-5-6, claude-opus-5-6
- Involvement: Fully AI-generated, human reviewed
- Adversarial review: n/a
