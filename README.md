# crowdsec-for-silo

Stops people from guessing passwords on your [Silo](https://siloserver.org) server.

It watches Silo for wrong passwords. When too many come from the same internet address, it bans
that address for 4 hours. The work is done by [CrowdSec](https://www.crowdsec.net), a free
security tool. You can see and change everything on a page inside Silo:

<img src="docs/images/plugin-page.png" width="600" alt="The CrowdSec page in Silo. It says that there are no problems in the setup, that CrowdSec is reading Silo's log and that blocking is on, and lists two banned addresses, each with an Unban button.">

Silo already slows down guessing, and locks a username for 15 minutes after 10 different wrong
passwords. This goes further: whoever is guessing can't reach your server at all, so they can't
try other usernames either.

Unofficial. Not affiliated with or endorsed by CrowdSec or Silo Media L.L.C.

## Will it work for me?

You need Silo running in Docker on a Linux machine, and
[Git](https://git-scm.com/downloads/linux) and the
[Compose plugin](https://docs.docker.com/compose/install/linux/) on the same machine.

What it can do depends on how people reach your Silo from outside:

| People reach Silo | Finds guessing | Blocks it |
|---|---|---|
| Directly, through a port you opened in your router | Yes | Yes |
| Through a reverse proxy on the same machine, such as nginx or Caddy | Yes | Yes |
| Through a reverse proxy on another machine | Yes | Yes, with [one more step](docs/proxy.md) |
| Through Cloudflare's proxy, or a tunnel | Yes | No |

With any proxy or tunnel, Silo has to know about it: it must be in Silo's trusted proxies
setting.

It watches sign-ins in Silo itself, and in apps that sign in the Jellyfin or Audiobookshelf way.
For those apps, Silo has to be from December 2026 or newer.
[What's covered](docs/details.md#whats-covered) has the details.

## Install

### 1. Set it up on your server

Open a terminal on the machine that runs Silo, and run these one after the other:

```sh
git clone https://github.com/jimmy-1990/crowdsec-for-silo.git
cd crowdsec-for-silo
./setup.sh
```

If people reach Silo through a reverse proxy on another machine, end the last line with
`--proxy` and the proxy's private address, such as `./setup.sh --proxy 192.168.1.20`. That's the
one in your home network, or in a VPN such as Tailscale. [Here's what that does](docs/proxy.md).

`setup.sh` finds Silo by itself and asks a few questions:

- **Take part?** CrowdSec's users share which addresses attack them. If you take part, you're
  also protected from addresses that attacked others.
- **Use the plugin?** That's the page inside Silo. Say yes, unless you prefer commands.
- **Allow changes in the plugin?** With yes, you can unban people and change settings on that
  page. Everyone who is an admin in Silo can then do that.
- **Sign in once with a wrong password.** This shows that it works, and makes sure that you
  can't ban yourself.
- **Turn on blocking?** Until you say yes, it only watches. The table above shows whether it can
  block in your case.

At the end it checks everything, and prints a connection code for the next step.

### 2. Add the page to Silo

In Silo's admin area, open **Plugins**, then **Catalog**.

1. Scroll down to **Repositories** and choose **Add repository**. The name is
   `crowdsec-for-silo`, and this is the address:

   ```
   https://github.com/jimmy-1990/crowdsec-for-silo/releases/latest/download/catalog.json
   ```

   <img src="docs/images/add-repository.png" width="600" alt="The Repositories section in Silo, with the name and the address filled in and an Add button.">

2. **CrowdSec status** now shows under **Other sources**. Install it and open it. Silo says that
   it hasn't reviewed the plugin. That's normal for plugins outside Silo's own catalog.
3. Paste the connection code. Choose **Check connection**, then **Save config**.

   <img src="docs/images/connection-code.png" width="600" alt="The plugin's settings in Silo, with a field for the connection code and the buttons Check connection and Save config.">

You're done. The page is in the admin menu, under **Plugin apps**, and called **CrowdSec**.

## Use it

If something is set up wrong, the page says so at the top, with what to do about it.

If you allowed changes, you can do these on the page:

- Unban someone, or ban an address.
- Choose addresses that are never banned. **Find my address** looks up your own, so you don't have to.
- Set how many wrong passwords lead to a ban, and how long it lasts. Whoever comes back can be
  banned for longer each time.
- Turn blocking on and off, and sharing with CrowdSec.
- Block everyone on a blocklist, from a link or from your own file. Links are downloaded again every day.
  Reverse proxies on other machines can block them too, and you choose which ones do.
- Check whether an address is blocked, and why.
- See who was blocked in the last 7 days, and let them in if you know them.
- See which ports are open on the machine that runs Silo, and what uses them.

Without the plugin, there are [commands for most of these](docs/details.md#commands).

You can change your mind about anything. In the `crowdsec-for-silo` folder:

| To do this | Run |
|---|---|
| Check that everything works | `./check.sh` |
| Get the newest version | `./update.sh` |
| Turn on blocking | `./setup.sh --block` |
| Add the page to Silo, or see the connection code again | `./setup.sh --plugin` |
| Allow changes on the page, or stop allowing them | `./setup.sh --changes yes` or `no` |
| Watch another container, if Silo's got a new name | `./setup.sh --container NAME` |
| Block at a reverse proxy on another machine | `./setup.sh --proxy ADDRESS` ([how](docs/proxy.md)) |

The page inside Silo updates itself. What's new is in the [changelog](CHANGELOG.md).

## If something is wrong

Look at the top of the page in Silo first. If there's a problem in your setup, it's listed there with a
command that you can copy, or a step to do by hand. `./check.sh` does the same without the page.

- **Someone was banned by mistake.** Choose **Unban** on the page. If it was you, open Silo from
  your home network or another internet connection, because only the one you used is banned. Or run this on
  the server, with the banned address:
  `docker compose exec crowdsec cscli decisions delete --ip 203.0.113.10`
- **Wrong passwords don't show up.** In Silo's log settings, the level must be info or debug,
  and `apiv2`, `apiv2 request` and `password sign-in refused` must not be on the quiet list.
- **Your reverse proxy has its own CrowdSec, and it bans people who just use Silo.** There's
  [an exception for that](docs/proxy.md#if-the-proxy-already-runs-crowdsec).
- **Everyone seems to have the same address.** Silo sees your proxy instead of your visitors. Add
  the proxy to Silo's trusted proxies.
- **The page can't connect.** Run `./setup.sh --plugin` and paste the code again.

Still stuck? [Open an issue](https://github.com/jimmy-1990/crowdsec-for-silo/issues). Leave out
your connection code, and any addresses you don't want to be public.

## Remove it

To remove only the page, uninstall the plugin in Silo, then run `./setup.sh --no-plugin`.

If you block at a reverse proxy on another machine, [remove it there](docs/proxy.md#remove-it) first.

To remove everything, including the bans, uninstall the plugin in Silo, run
`docker compose --profile "*" down -v` in the `crowdsec-for-silo` folder, then delete the folder.

## Good to know

- A ban blocks the address from everything on that machine, not only from Silo.
- People who share an internet connection share an address, so they count together. Addresses in
  your own home network are never banned.
- If you take part in sharing, CrowdSec gets the address, the time and the kind of each attack.
  [How to turn that off](docs/details.md#privacy)

More: [blocking at a reverse proxy](docs/proxy.md), [details](docs/details.md), and
[development and tests](docs/development.md).

## License

MIT. The parts it uses have [their own licenses](docs/development.md#licenses). CrowdSec and Silo
are trademarks of their respective owners.

## AI Disclosure

- Harness: Claude Code 2.1.355
- Tool(s): Claude Code
- Model(s): claude-sonnet-5-6, claude-opus-5-6
- Involvement: Fully AI-generated, human reviewed
- Adversarial review: n/a
