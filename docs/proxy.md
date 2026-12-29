# Block at a reverse proxy on another machine

If people reach Silo through a reverse proxy on another machine, Silo's own machine only ever
sees the proxy. So the ban has to happen on the proxy. CrowdSec stays next to Silo, and a small
program on the proxy, called a bouncer, does the blocking.

You don't need this if the proxy runs on the same machine as Silo. Then just say yes to blocking.

## What you need

- The proxy runs Linux and Docker. It also works [without Docker](#without-docker-on-the-proxy), with a few
  more steps.
- Both machines are on the same private network, such as your home network, or a VPN such as
  Tailscale or WireGuard. What they tell each other isn't encrypted, so it must never go over the
  open internet.
- Silo's trusted proxies setting includes the proxy. Without that, Silo sees the proxy's address
  for everyone, and guessing isn't detected.

This can't block people who come through Cloudflare's proxy or a tunnel, because your proxy
doesn't see their addresses either.

## Set it up

1. On the machine that runs Silo, in the `crowdsec-for-silo` folder, run this with the proxy's
   private address:

   ```sh
   ./setup.sh --proxy 192.168.1.20
   ```

2. It prints a command. Run that on the proxy. There's a key in it, so treat it like a password.
3. Go back to the first machine and press Enter. It tells you when the proxy is connected.

`setup.sh` also makes sure that the proxy itself is never banned, because that would shut out
everyone.

A ban on the proxy blocks the address from all sites on it, not only from Silo.

The proxy also blocks the [blocklists](details.md#blocklists) that you add on the page in Silo, within
about 2 minutes. That works even if blocking is off on Silo's machine. Big lists need memory on the
proxy too.

If people use a VPN to get to your sites, think about turning the lists off for that proxy. The page has a
button for that, and bans still work there. Many people share a VPN's address, so those often end up on
public lists. For the same reason, a ban on someone who guesses passwords through a VPN also keeps out
others who use the same VPN address, until it ends.

For more than one proxy, do this once for each. They can be on different networks, such as one at home
and one that's connected over Tailscale. After a restart of either machine, everything starts again by
itself.

## Check it

`./check.sh` on Silo's machine shows whether the proxy is connected. If it isn't, run this on the
proxy to see why:

```sh
docker logs crowdsec-for-silo-proxy
```

Without Docker, that's `sudo journalctl -u silo-bans -u silo-blocklists`.

Usually the proxy can't reach Silo's machine. It uses two ports there: 8081 for the bans and 8083 for the
blocklists. Things to look at:

- **A firewall** on Silo's machine or in between has to let both ports through, but only for the proxy.
- **A VPN's own access rules** may only allow some ports. In Tailscale, that's under "Access controls".
- **The address of Silo's machine** may have changed. Run the `./setup.sh --proxy` command again, then the
  command it prints on the proxy.

If bans arrive but the page in Silo says that the proxy doesn't block your lists, probably only port 8081
gets through. That's fine if you don't want the lists there: turn them off for that proxy on the page.

You can change both ports in `.env`, with `LAPI_PORT` and `LISTS_PORT`.

If Silo's machine can't be reached, the proxy keeps the lists it has for 2 days.

If you set this up with v0.8.0 or older and `LAPI_ADDRESS` in `.env` belongs to a VPN, CrowdSec can't start
after a reboot until the VPN is up. To change that, set `LAPI_ADDRESS=127.0.0.1` there, then run the
`./setup.sh --proxy` command again. The proxies don't need anything new.

### See who was blocked

The page in Silo also shows whom the proxy blocked. The proxy sends that over the port for the blocklists,
8083. If the page says that a proxy doesn't tell:

- The proxy may still have a version from before that worked. [Update it](#update-it).
- Port 8083 has to get through to Silo's machine, even if you don't want the blocklists there. Turning the
  lists off on the page doesn't change this.
- Without Docker, both `silo-bans` and `silo-blocklists` have to run on the proxy.

Everything else works without it.

## If the proxy already runs CrowdSec

Then you have a second CrowdSec, with its own rules. The usual ones for web servers take normal use of
Silo for an attack, because its apps make many requests in a short time. People get banned for
`http-probing` or `http-crawl-non_statics` although they did nothing wrong.

[`proxy/silo-app.yaml`](../proxy/silo-app.yaml) is an exception for that. With it, scanners still count,
and so does everything that works without signing in, such as wrong passwords and creating an account.
Your other sites aren't affected.

1. Copy the file to `/etc/crowdsec/parsers/s02-enrich/silo-app.yaml` on the proxy.
2. It has to know which requests are for Silo. It looks for `silo` in the name of the log file or
   container, or for an address that starts with `silo.`. If neither is true for you, change the line
   that starts with `filter:`.
3. Restart CrowdSec there, for example with `sudo systemctl restart crowdsec`.
4. Unban whoever is already banned: `sudo cscli decisions delete --ip 203.0.113.10`.

It's tested with CrowdSec's rules for nginx. That CrowdSec bans faster than the one here: about 6 wrong
passwords in quick succession are enough.

## Update it

`./update.sh` only updates Silo's machine. A proxy keeps working with the version it has. To update
it too, run `./setup.sh --proxy` with its address again, and run the printed command on the proxy.
It replaces the old one. [Without Docker](#without-docker-on-the-proxy), download the files again instead.

A proxy that you set up with v0.7.0 or older needs this once to get the blocklists. One from v0.9.0 or
older needs it once so that the page in Silo can show whom it blocked.

## Remove it

On the proxy ([without Docker](#without-docker-on-the-proxy), it's another command):

```sh
docker stop crowdsec-for-silo-proxy && docker rm crowdsec-for-silo-proxy
```

Don't use `docker rm -f` for this. Then it can't clean up, and your blocklists stay blocked there until
that machine restarts.

After 5 minutes, the page in Silo says that the proxy stopped asking for bans, and has a button to
remove it. Use it, so that the proxy's key stops working. Without the page, or if you haven't allowed
changes there, run this on Silo's machine, with the proxy's address:

```sh
docker compose exec crowdsec cscli bouncers delete proxy-192.168.1.20
```

## Set up before this command existed?

A proxy that you set up by copying the `bouncer` folder keeps working. If you'd like to switch, run
`./setup.sh --proxy` as above. The printed command replaces the old bouncer. Afterwards you can
delete the folder on the proxy, and the old key with
`docker compose exec crowdsec cscli bouncers delete proxy`. If you gave it another name, use that.
`docker compose exec crowdsec cscli bouncers list` shows them all.

## Without Docker on the proxy

The proxy needs systemd, as in Debian and Ubuntu. This also works next to a CrowdSec that the proxy
already has.

1. On the proxy, install CrowdSec's firewall bouncer. If the proxy already has it, for a CrowdSec of its
   own, go to step 2. Otherwise:

   ```sh
   sudo apt update
   sudo apt install --no-install-recommends nftables curl crowdsec-firewall-bouncer
   sudo systemctl disable --now crowdsec-firewall-bouncer
   ```

   Without `--no-install-recommends`, that would also install a whole CrowdSec, which isn't
   needed here. The last line turns off the service that comes with the bouncer. Step 5 starts another
   one instead.

2. Download a few small files:

   ```sh
   sudo mkdir -p /opt/silo-blocklists
   cd /opt/silo-blocklists
   for file in proxy/bans.sh proxy/silo-bans.service bouncer/config.yaml bouncer/bans.nft \
     bouncer/lists.sh bouncer/blocklist.sh bouncer/blocked.sh proxy/silo-blocklists.service; do
     sudo curl -fsSLO "https://raw.githubusercontent.com/jimmy-1990/crowdsec-for-silo/main/$file"
   done
   sudo chmod +x bans.sh lists.sh blocklist.sh blocked.sh
   ```

3. On Silo's machine, run `./setup.sh --proxy` with the proxy's address, and skip the wait with `s`.
4. On the proxy, create the file `/etc/silo-blocklists.env` with the four values from the printed
   command, and make sure that only root can read it, with `sudo chmod 600 /etc/silo-blocklists.env`:

   ```
   LAPI_ADDRESS=192.168.1.10
   LAPI_PORT=8081
   LISTS_PORT=8083
   BOUNCER_KEY=the key
   ```

5. Start both parts, now and after every restart. The first one blocks who gets banned, the second one
   the [blocklists](details.md#blocklists) from the page in Silo:

   ```sh
   sudo systemctl enable --now /opt/silo-blocklists/silo-bans.service
   sudo systemctl enable --now /opt/silo-blocklists/silo-blocklists.service
   ```

   The second one also tells Silo's machine who was blocked. If you don't want the lists on this proxy, turn
   them off for it on the page.

`sudo journalctl -u silo-bans -u silo-blocklists` shows whether it works. To update it, do step 2
again, then `sudo systemctl daemon-reload` and `sudo systemctl restart silo-bans silo-blocklists`. To
stop it, use `sudo systemctl disable --now silo-bans silo-blocklists`, which also removes everything
from the firewall.
