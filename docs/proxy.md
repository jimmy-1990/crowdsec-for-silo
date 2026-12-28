# Block at a reverse proxy on another machine

If people reach Silo through a reverse proxy on another machine, Silo's own machine only ever
sees the proxy. So the ban has to happen on the proxy. CrowdSec stays next to Silo, and a small
program on the proxy, called a bouncer, does the blocking.

You don't need this if the proxy runs on the same machine as Silo. Then just say yes to blocking.

## What you need

- The proxy runs Linux and Docker.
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

For more than one proxy, do this once for each. After a restart of either machine, everything
starts again by itself.

## Check it

`./check.sh` on Silo's machine shows whether the proxy is connected. If it isn't, run this on the
proxy to see why:

```sh
docker logs crowdsec-for-silo-proxy
```

Usually the proxy can't reach Silo's machine: a firewall is in between, or `LAPI_ADDRESS` in
`.env` isn't the address that the proxy can use. Fix that, run the `./setup.sh --proxy` command
again, and run the command it prints on the proxy.

The proxy uses two ports on Silo's machine: 8081 for the bans and 8083 for the blocklists. If bans
arrive but the page in Silo says that the proxy doesn't block your lists, a firewall may only let the
first one through. You can change both in `.env`, with `LAPI_PORT` and `LISTS_PORT`.

If Silo's machine can't be reached, the proxy keeps the lists it has for 2 days.

If `LAPI_ADDRESS` belongs to a VPN, the VPN has to be up before Docker starts. Otherwise CrowdSec
can't start after a reboot.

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
It replaces the old one.

A proxy that you set up with v0.7.0 or older needs this once to get the blocklists.

## Remove it

On the proxy:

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

Install [CrowdSec's firewall bouncer](https://docs.crowdsec.net/u/bouncers/firewall/) on the proxy
and stop when it asks for a key. Run `./setup.sh --proxy` with the proxy's address, and skip the
wait with `s`. Then use the address, port and key from the printed command in the bouncer's
configuration.

That bouncer only does the bans. If you also want the [blocklists](details.md#blocklists) from the page
in Silo there, the proxy needs `nftables`, `curl` and systemd:

1. Download three small files:

   ```sh
   sudo mkdir -p /opt/silo-blocklists
   cd /opt/silo-blocklists
   for file in bouncer/lists.sh bouncer/blocklist.sh proxy/silo-blocklists.service; do
     sudo curl -fsSLO "https://raw.githubusercontent.com/jimmy-1990/crowdsec-for-silo/main/$file"
   done
   sudo chmod +x lists.sh blocklist.sh
   ```

2. Create the file `/etc/silo-blocklists.env` with the three values from the printed command, and make
   sure that only root can read it, with `sudo chmod 600 /etc/silo-blocklists.env`:

   ```
   LAPI_ADDRESS=192.168.1.10
   LISTS_PORT=8083
   BOUNCER_KEY=the key
   ```

3. Start it, now and after every restart:

   ```sh
   sudo systemctl enable --now /opt/silo-blocklists/silo-blocklists.service
   ```

`sudo journalctl -u silo-blocklists` shows whether it works. To update it, do step 1 again, then
`sudo systemctl restart silo-blocklists`. To stop it, use
`sudo systemctl disable --now silo-blocklists`, which also removes the lists from the firewall.
