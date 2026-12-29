# Changelog

## v0.10.0

- **Recently blocked**: the plugin's page now shows who was blocked in the last 7 days, when they last tried, and
  whether a ban or a blocklist did it. If you know someone there, a button lets them in for good.
- **Reverse proxies** can tell the page whom they blocked, too. Each one needs an update for that: see
  [docs/proxy.md](docs/proxy.md#update-it). Without it, everything else keeps working.

To get it, run `./update.sh`. The plugin updates itself within a day, and the connection code stays the
same. The page starts with an empty list and fills it from then on.

## v0.9.0

- **Reverse proxies on different networks**, such as one at home and one on Tailscale, can now both be
  connected. Run `./setup.sh --proxy` once for each.
- **A proxy on a VPN**: CrowdSec now also starts while the VPN isn't up yet. If you set this up before, see
  [docs/proxy.md](docs/proxy.md#check-it).
- **Blocking at a reverse proxy**: if your setup is from v0.1.0, `./setup.sh --proxy` could print an address
  that the proxy can't reach. It now finds the right one, also after this machine's address has changed.
- **Blocklists at a reverse proxy**: the plugin's page now has a button for each proxy that keeps your lists
  from being blocked there. That's for people who use a VPN, because VPN addresses are often on such lists.
  Bans still work there.
- **A reverse proxy without Docker** can now block bans with a ready-made service, also over IPv6 and next to
  a CrowdSec that it already has. See [docs/proxy.md](docs/proxy.md#without-docker-on-the-proxy).

To get it, run `./update.sh`. The plugin updates itself within a day, and the connection code stays the
same. Your proxies don't need anything new.

## v0.8.0

- **Jellyfin and Audiobookshelf apps**: wrong passwords there now count too. For that, Silo has to be from
  December 2026 or newer. `./check.sh` tells you if yours is too old.
- **Invite codes**: guessing them when signing up now counts too.
- **Fewer wrong bans**: a sign-in that Silo refuses for another reason, such as a disabled account, no longer
  counts as a wrong password.
- **If your reverse proxy runs its own CrowdSec**, there's now
  [an exception](docs/proxy.md#if-the-proxy-already-runs-crowdsec) that keeps it from banning people who just use
  Silo.
- **Problems in your setup**: the Silo plugin now finds them and shows them at the top of its page, each
  with a command to copy or a step to do. For example, it notices when CrowdSec watches the wrong container,
  when Silo's log settings hide what this needs, or when an exception keeps everyone from being banned.
  If you allow changes, two of them have a button: never ban your proxy's address, and remove a proxy that
  you don't use any more.
  `./check.sh` finds more of them too.
- **Bigger blocklists**: all lists together can now have 5 million entries instead of 500,000. The page says
  so if there isn't enough memory for that.
- **Your own blocklist**: you can now upload one as a file.
- **Blocklists at a reverse proxy**: a proxy on another machine now blocks your lists too, for all of its
  sites. If you already have one, run `./setup.sh --proxy` with its address again, then the command that it
  prints. Without Docker on the proxy, see [docs/proxy.md](docs/proxy.md#without-docker-on-the-proxy).
- **If Silo's container gets a new name**, `./setup.sh --container NAME` now switches to it. Before, that only
  worked the first time.
- **Fixed**: right after changing a limit, the page could say for a moment that CrowdSec isn't answering.
- **Fixed**: running `./check.sh` just as CrowdSec started could keep the page from working until the next
  restart.

To get it, run `./update.sh`. The plugin updates itself within a day, and the connection code stays the
same.

## v0.7.0

- **Open ports**: the Silo plugin now shows which ports are open on the machine that runs Silo, and
  which container or service uses each one. It only shows them.
- **Slow guessing**: you can now also set how many wrong passwords lead to a ban when they're spread out.
  It stays at more than 20 until you change it.
- **Sharing with CrowdSec**: the Silo plugin now shows whether CrowdSec tells its central service about
  attacks, and can turn that on and off. See [docs/details.md](docs/details.md#privacy).
- **Fixed**: turning sharing off now also removes the community blocklist right away. Before, its addresses stayed
  blocked until their time ran out.

To get it, run `./update.sh`. The plugin updates itself within a day, and the connection code stays the
same. If you haven't allowed changes from the plugin and blocking is off, also run
`./setup.sh --changes yes`.

## v0.6.0

- **Your own blocklists**: add a link to a list of addresses in the Silo plugin, and everyone on it is
  blocked. Ranges work too, and the list is downloaded again every day. This only works at the firewall
  of Silo's own machine, not at a reverse proxy on another one, and for up to 500,000 entries. See
  [docs/details.md](docs/details.md#blocklists).
- **Is this address blocked?** The plugin now tells you, and why.
- **Fixed**: a change right after saving new limits could still fail with "CrowdSec isn't answering".
  v0.5.0 only fixed that in part.

To get it, run `./update.sh`. The plugin updates itself within a day, and the connection code stays the
same. If the plugin can't turn blocking on and off yet, also run `./setup.sh --changes yes`.

## v0.5.0

- **Longer bans for whoever comes back**: turn this on in the Silo plugin, and someone who's banned
  again within 30 days is banned for a day, then for a week. It's off until you turn it on.
- **Never ban your own address with a button**: **Find my address** in the Silo plugin shows the address
  that Silo sees you at, and offers to add it to the never-ban list.
- **Nothing is built on your machine anymore**: the part that does the blocking and the plugin's
  helper are now downloaded ready-made, for amd64 and arm64. If that fails, they're still built
  on your machine.
- **Blocking at a reverse proxy is one command**: `./setup.sh --proxy ADDRESS` sets everything up
  on Silo's machine and prints the command to run on the proxy.
- **Setup is easier**: it suggests the Silo plugin, prints the steps to add it in Silo, and never
  bans your own address without you having to edit a file.
- **`./setup.sh --no-plugin`** removes what the plugin needs. The old instructions left the part that
  does the blocking running without a use.
- **Fixed**: a change on the plugin's page right after saving new limits could fail with "CrowdSec
  isn't answering".
- **A shorter README** with pictures. The rest is in the `docs` folder.

To get it, run `./update.sh`. The plugin updates itself within a day, and the connection code stays the
same. A proxy that you set up earlier keeps working. To update it, see
[docs/proxy.md](docs/proxy.md#set-up-before-this-command-existed).

## v0.4.0

- **Change the settings in the Silo plugin**: how many wrong passwords lead to a ban, how long
  it lasts, and whether this machine blocks at all. Nothing has to restart.

If you use the plugin, run `./update.sh`. To turn blocking on and off there, also run
`./setup.sh --changes yes`, even if you did before: it starts the part that does the blocking,
and leaves blocking as it is. The connection code stays the same.

## v0.3.0

- **Change who is banned in the Silo plugin**: unban someone, ban an address for a while, and
  choose addresses that are never banned. No restart needed.

This is off until you allow it. If you already use the plugin, run `./update.sh`, then
`./setup.sh --changes yes`. The connection code stays the same, so there's nothing to do in
Silo. Everyone who is an admin in Silo can then make changes.

## v0.2.0

- **The Silo plugin shows whether everything works**, not only the bans: whether CrowdSec is
  reading Silo's log and understands the sign-in lines, whether blocking is on, here and at a
  reverse proxy, and what was detected recently.

If you already use the plugin, run `./update.sh`, then `./setup.sh --plugin`, and paste the
new connection code into its settings. Until then it only shows the bans.

To remove everything, the command is now `docker compose --profile "*" down -v`.

## v0.1.0

First release. It reads the sign-in lines in Silo's log, spots password guessing, and can
block the address at the host firewall.

- **Detection** of fast and slow guessing. IPv6 is counted and banned by `/64`.
- **Blocking**, off until you turn it on. It covers Docker's published ports and the
  host's own, over IPv4 and IPv6.
- **Blocking at a reverse proxy** on another machine, with a separate key for each proxy.
- **A Silo plugin**, optional, that shows the current bans on an admin page.
  `setup.sh` gets everything ready for it, and Silo keeps it up to date.
- **`setup.sh`** does the whole install: it finds Silo, starts CrowdSec, tries it with a real
  sign-in, makes sure you can't lock yourself out, and turns on blocking if you want it.
- **`update.sh`** gets the newest version and applies it.
- **`check.sh`** finds a broken setup, sign-in lines it can't read, visitors whose real
  address is hidden, and proxies that aren't connected. It can run from cron.

Good to know:

- Only Silo's own sign-in is covered. Jellyfin-compatible and Audiobookshelf sign-ins are
  not ([#7](https://github.com/jimmy-1990/crowdsec-for-silo/issues/7)).
- Visitors who come through a tunnel or Cloudflare's proxy can be detected, but not
  blocked.
- Not tested: blocking over IPv6 with a real Silo server, arm64, and JSON logs from a real
  server ([#6](https://github.com/jimmy-1990/crowdsec-for-silo/issues/6)).
- By default, CrowdSec registers with its central service and may share the attacks it
  sees. Set `DISABLE_ONLINE_API=true` in `.env` to turn that off.
