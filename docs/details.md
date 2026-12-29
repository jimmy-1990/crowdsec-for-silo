# Details

- [What gets banned](#what-gets-banned)
- [What's covered](#whats-covered)
- [Blocklists](#blocklists)
- [Commands](#commands)
- [Settings](#settings)
- [Check it every day](#check-it-every-day)
- [Real addresses](#real-addresses)
- [The page in Silo](#the-page-in-silo)
- [Privacy](#privacy)
- [Limits](#limits)

## What gets banned

| Rule | Leads to a ban |
|---|---|
| `silo-bf` | 10 wrong passwords in quick succession |
| `silo-slow-bf` | More than 20 wrong passwords that arrive faster than one every 10 minutes |

Both count per address. A ban lasts 4 hours, which is CrowdSec's default. On the page in Silo, you
can change that, set the first rule to between 3 and 20 wrong passwords, and the second one to between
3 and 100. For the second rule, one wrong password is forgotten every 10 minutes, so mistyping now and
then never adds up.

**Longer bans.** On the page in Silo, you can turn on longer bans for whoever comes back. Someone who's
banned again within 30 days is then banned for a day, and after that for a week. If the normal ban
already lasts a day, the second one lasts a week.

- It's off until you turn it on, and bans from before that don't count.
- An attack that breaks both rules counts as one ban.
- If you unban someone on the page, that ban doesn't count. If you use the command below, it does.
- For this, CrowdSec remembers bans for 30 days instead of 7.

For IPv6, `silo-bf-ipv6` and `silo-slow-bf-ipv6` do the same, but count and ban the whole `/64`.
One internet connection usually has at least that many addresses, so banning just one would be easy
to get around.

These rules never ban private addresses, such as the ones in your home network.

If you take part in sharing, addresses on CrowdSec's community blocklist are blocked too.

## What's covered

| Way in | Does wrong guessing count? |
|---|---|
| Password, in Silo's website and apps | Yes |
| Password, in Jellyfin and Audiobookshelf apps | Yes, if Silo is from December 2026 or newer |
| Invite code, when signing up | Yes. So does a password that Silo doesn't accept there |
| Profile PIN | No. It needs someone who's signed in, and Silo locks the PIN after a few tries |
| Code to sign in on a TV | No. It only works once someone who's signed in approves it |
| Sign-in links, app codes and API keys | No. They're random, and too long to guess |

- **Only wrong guesses count.** If Silo refuses a sign-in for another reason, such as a disabled account,
  or because it's too busy, nobody gets banned for it. Neither does an app whose sign-in ran out.
- **People on a VPN that Silo is connected to**, such as Tailscale, all share one address in Silo's log.
  If Silo's log says that a sign-in came that way, it isn't counted, because a ban would hit all of them.
- **Scanning isn't covered**, such as someone looking for known holes. The usual rules for that also ban
  people who just use Silo, because its apps make so many requests.

If your Silo is too old to log wrong passwords in other apps, `./check.sh` says so.

## Blocklists

On the page in Silo, you can add lists of addresses that you want to block, whether or not
they ever try your server. If you want to try one, start small. For example, this one has about 20,000
addresses that are on at least three other lists:

```
https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt
```

- **What works:** a plain list with one address or range per line. Comments and more columns are fine.
  Use an `https://` link to a list on the internet, or upload your own file.
- **Updates:** lists with a link are downloaded again every day. If that fails, the old copy stays and the
  page says so. To change a file, upload it again with the same name.
- **Size:** a file can have up to 3.5 MB, about 230,000 addresses. All lists together can have 5 million
  entries. A million need about 170 MB of memory, and twice that while a new version replaces the old
  one. If there isn't enough, the page says so and the old version stays.
- **Who's never blocked:** private addresses, and everyone who's never banned.
- **Where:** at this machine's firewall while blocking is on, and at every
  [reverse proxy on another machine](proxy.md) that you've set up. There, a list blocks people from all
  sites on the proxy, not only from Silo. The page says which proxies use your lists, and can
  turn them off for each one.
- **Big lists hit ordinary people**, because home and mobile addresses change hands, and many
  people share the address of a VPN. If someone can't reach Silo, use "Is this address blocked?" on the page.
- **Check the list's license.** Some don't allow commercial use.

Lists don't go through CrowdSec, so `cscli` doesn't show them. Only new connections are blocked, so your
server can still reach an address that's on a list.

## Commands

If you don't use the page in Silo, run these in the `crowdsec-for-silo` folder. Only the page can
change how many wrong passwords lead to a ban, how long a ban lasts, and whether it gets longer.

| To do this | Run |
|---|---|
| See who is banned | `docker compose exec crowdsec cscli decisions list` |
| See what was detected | `docker compose exec crowdsec cscli alerts list` |
| Unban an address | `docker compose exec crowdsec cscli decisions delete --ip 203.0.113.10` |
| Ban an address | `docker compose exec crowdsec cscli decisions add --ip 203.0.113.10 --duration 24h` |
| Turn on blocking | `./setup.sh --block` |
| Turn off blocking | `docker compose --profile enforce stop bouncer` |

To never ban an address, add it to `crowdsec/parsers/silo-allowlist.yaml`, then run
`docker compose restart crowdsec`. For IPv6, add the whole `/64` under `cidr`.

## Settings

`setup.sh` only changes settings that you give it an option for, so you can run it again at any time.
They're in `.env` and `crowdsec/parsers/silo-allowlist.yaml`. What you change on the page in Silo is
kept by CrowdSec itself, and survives updates.

`./setup.sh --help` lists all options, including the ones for installing without questions.

## Check it every day

A Silo update could change its log, and then nothing would be detected anymore, without an error.
To find out, run the check every day. With `--quiet` it prints only problems, and it exits with 1
if something is broken. For cron, with your own path:

```
0 9 * * * /path/to/crowdsec-for-silo/check.sh --quiet
```

Cron only tells you if it can send mail. Otherwise, run it from a monitoring tool.

In Silo's log settings, keep the level at info or debug, and keep `apiv2`, `apiv2 request` and
`password sign-in refused` off the quiet list. These settings can hide the lines that this depends on.

## Real addresses

Guessing is only detected if Silo sees the visitor's own address. There are two ways to lose it.

**A reverse proxy that Silo doesn't know.** Silo then sees the proxy's address for everyone. Add
the proxy to Silo's trusted proxies.

**Visitors who connect directly over IPv6.** Docker networks have IPv6 off by default, but
published ports still accept it. Docker then passes those visitors on from its own address, which is
private, so guessing from there is never detected.

If `check.sh` tells you about IPv6, add this to the end of Silo's own compose file, not the one
here. It needs Docker 27 or newer.

```yaml
networks:
  default:
    enable_ipv6: true
```

Then run `docker compose down` and `docker compose up -d` in Silo's folder. You don't need this if
your server has no public IPv6 address, or your router blocks incoming IPv6.

## The page in Silo

- It lists the bans from the rules here and the ones you added by hand, not the community blocklist,
  which holds thousands of addresses.
- Addresses from `silo-allowlist.yaml` are listed too, but only that file can change them.
- **Find my address** shows the address that Silo sees you at, and offers to never ban it. If that isn't
  your own address but your reverse proxy's, don't add it: see [Real addresses](#real-addresses).
- It refuses to ban private addresses, ranges, and addresses that are never banned.
- While blocking is off and no proxy blocks either, a ban from the page is listed but blocks nobody.
- **Recently blocked** shows who tried to reach this machine or a [reverse proxy](proxy.md#see-who-was-blocked)
  in the last 7 days while they were banned or on a blocklist. It's up to 2 minutes old. The firewall only
  sees addresses, so it can't tell who it was or which site they wanted, and the number of tries is rough.
  Bans from the community blocklist show up as bans too.
- **Open ports** shows what's open on the machine that runs Silo, and which container or service uses
  it, up to a minute old. It can't open or close anything. An open port isn't always reachable from the
  internet: the page can't see what your router or a firewall lets through. Ports of containers usually
  get around the rules of `ufw`. This needs changes to be allowed or blocking to be on.
- `./check.sh` finds a few things that the page doesn't, such as a Docker network without IPv6.

**Problems in your setup** are at the top of the page, the worst first. Red ones mean that guessing isn't
detected or blocked, yellow ones that something else needs a look. The page looks again every minute, so
what you've fixed goes away. It finds these:

- CrowdSec can't read Silo's log, or watches a container that isn't there.
- Silo's log settings hide what this needs, or Silo is too old to log wrong passwords in other apps.
- Silo sees Docker's address instead of the visitor's.
- Nobody would be banned, because of an exception, a changed rule or something you added to CrowdSec. To
  find out, CrowdSec tries a few made-up wrong passwords every hour. They don't count, and nobody else
  gets to see them.
- Your proxy's own address could get banned, or it stopped asking for bans.
- Blocking should be on, but doesn't work.
- CrowdSec's port is open to strangers, or your own CrowdSec settings override the ones on the page.

The page never changes any of this by itself. If you allow changes, two of them have a button: never ban
your proxy's address, and remove a proxy that you don't use any more. Everything else needs the command or
the step that the page shows, because the helper has no access to Docker or to `.env`.

**How it works.** The plugin asks a small helper, which `setup.sh` starts next to CrowdSec. Silo can
reach it, other machines can't. The helper can't use Docker or change the firewall. It downloads your
blocklists, but only from the internet, not from your own network. If you allow
changes, the part that does the blocking also runs while blocking is off, so that the page can turn
it on. Until then, it adds nothing to the firewall.

If you block at a reverse proxy on another machine, a second small program on Silo's machine gives it the
finished blocklist. It only answers proxies that you've set up, and it has no access to CrowdSec.
If your proxies are on more than one network, or on a VPN, a third one listens on the addresses there and
passes the connections on. It has no rights on your machine, and it never listens on a public address.

For **Recently blocked**, the firewall notes each address that it drops. The part that does the blocking
reads that every minute, and the helper keeps it for 7 days, at most 1,000 addresses for each machine. Proxies
send theirs to the small program that gives them the blocklists. It stays on your own machines.

For **Open ports**, that part lists this machine's ports and the names of the services that opened
them. It can't see the programs themselves. CrowdSec's container adds the names of your containers and
their ports. Nothing of this leaves your machine.

Silo doesn't tell plugins where a visitor comes from. For **Find my address**, the page makes a request
to Silo, and CrowdSec's container looks up that request in Silo's log. No other website is asked.

CrowdSec's container also looks for problems in your setup, because it can read Silo's log. It only
passes on what's wrong, never a line from the log.

**The connection code** contains the helper's address and a key. It's made from `.env` and stays
the same when you update. It only changes if you change `HELPER_ADDRESS`, `HELPER_PORT` or
`PLUGIN_KEY` there. Then run `./setup.sh --plugin` for the new one.

**Updates.** Silo checks for a new version once a day and installs it. To be asked first, change
"Update automatically" in the plugin's settings. If you installed the plugin by uploading its file,
it doesn't update: uninstall it, then add it [as in the README](../README.md#2-add-the-page-to-silo).
That clears its settings.

**From v0.1.0.** A plugin that you set up with v0.1.0 only shows the bans. For the rest, run
`./update.sh`, then `./setup.sh --plugin`, and paste the new code into the plugin's settings.

**Removing it.** Uninstall it in Silo, then run `./setup.sh --no-plugin`. Blocking stays as it is.
Addresses that you added on the page are still never banned. To see them, run
`docker compose exec crowdsec cscli allowlists inspect silo`.

Like any Silo plugin, it runs with the same access as Silo itself.

## Privacy

By default, CrowdSec registers with its central service. It sends it the address, the time and the
rule for each attack it sees, and gets the community blocklist in return. It also sends some facts
about itself, such as its version and the names of its rules. Bans that you add by hand aren't sent.
`setup.sh` asks about this before CrowdSec first starts.

To turn this on or off later, use the page in Silo. That takes a few seconds. After turning it on, the
community blocklist can take up to two hours to arrive. Turning it off also removes that list.

Without the page, run this in the `crowdsec-for-silo` folder, with `on` or `off`:

```sh
docker compose exec crowdsec sh -c 'echo off > /settings/sharing'
```

Either way, that stays until someone changes `DISABLE_ONLINE_API` in `.env`. That's where the answer
from `setup.sh` is.

## Limits

- **Blocking only works on the machine that visitors connect to.** Behind a reverse proxy on another
  machine, [block there](proxy.md). Behind Cloudflare's proxy or a tunnel, guessing is detected but
  can't be blocked with this.
- **A ban counts for the whole machine**, not only for Silo. On a reverse proxy, that includes your
  other sites.
- **Bans on a range that you add yourself don't fully work.** The firewall bouncer
  [can't block ranges](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/396). It only
  blocks the first address, or the first `/64` for IPv6. Bans from the rules above aren't affected.
- **Silo Direct** hasn't been tested.
- **CrowdSec can read container details**, including environment variables. It reaches Docker
  through a proxy that only allows reading.
