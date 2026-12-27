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

## Remove it

On the proxy:

```sh
docker rm -f crowdsec-for-silo-proxy
```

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
