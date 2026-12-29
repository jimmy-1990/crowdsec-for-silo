#!/usr/bin/env python3
"""Check how the bouncer's container loads the plugin's blocklists, next to Silo and at a proxy.

Needs Docker. The containers have no network, and a firewall of their own, so nothing on this
machine is blocked. A stand-in takes the place of CrowdSec's bouncer, which needs CrowdSec.
"""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time

from run import ROOT, docker

SPACE = "MemAvailable:   {} kB\n"
SMALL = ["203.0.113.9", "198.51.100.0-198.51.100.255", "2a00:1450::-2a00:1450::ffff:ffff:ffff:ffff"]


class Bouncer:
    def __init__(self, folder):
        self.settings, self.ok = folder / "settings", True
        self.settings.mkdir()
        self.settings.chmod(0o777)
        self.memory = folder / "meminfo"
        self.memory.write_text(SPACE.format(8_000_000))
        self.stand_in = folder / "bouncer"
        self.stand_in.write_text("#!/bin/sh\nexec sleep infinity\n")
        self.stand_in.chmod(0o755)
        self.image = docker("build", "-q", str(ROOT / "bouncer")).strip()
        self.containers = []
        self.start()

    def start(self):
        self.id = self.run_bouncer("--network", "none", "-v", f"{self.settings}:/settings")

    def run(self, *args):
        self.containers.append(docker("run", "-d", *args).strip())
        return self.containers[-1]

    def run_bouncer(self, *args):
        return self.run("--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                        "-v", f"{self.memory}:/proc/meminfo:ro",
                        "-v", f"{self.stand_in}:/usr/local/bin/crowdsec-firewall-bouncer:ro", *args, self.image)

    def remove(self):
        docker("run", "--rm", "-v", f"{self.settings}:/settings", "--entrypoint", "sh", self.image,
               "-c", "rm -rf /settings/*")
        subprocess.run(["docker", "rm", "-fv", *self.containers], stdout=subprocess.DEVNULL)

    def publish(self, version, lines):
        """Like the helper: a new file takes the place of the old one."""
        new = self.settings / "new"
        new.write_text("\n".join([f"# {version}", *lines, ""]))
        new.rename(self.settings / "blocklist")

    def read(self, name):
        path = self.settings / name
        return path.read_text().strip() if path.exists() else None

    def blocked(self):
        """The start of each set, and the rules."""
        return docker("exec", self.id, "sh", "-c", "nft list tables | grep silo-blocklists | while read -r line; do"
                      " nft -t list $line; nft list $line | grep -m 5 -A 3 elements; done 2>/dev/null; true")

    def visit(self, address, banned=False):
        """Someone tries to get in from this address, which is one of the machine's own."""
        if banned:  # as CrowdSec's bouncer does it
            docker("exec", self.id, "nft", "add", "element", "ip", "crowdsec-silo", "crowdsec-silo-bans", f"{{ {address} }}")
        return subprocess.run(["docker", "exec", self.id, "ping", "-c", "1", "-W", "1", "-I", address, "127.0.0.1"],
                              stdout=subprocess.DEVNULL).returncode == 0

    def expect(self, name, true, within=15):
        end = time.time() + within
        while not (passed := true()) and time.time() < end:
            time.sleep(0.2)
        self.ok &= passed
        print(f"{'PASS' if passed else 'FAIL'}  {name}", flush=True)
        if not passed:
            print(docker("logs", "--tail", "20", self.id), self.blocked()[:2000])


class Proxy(Bouncer):
    """The bouncer on a proxy, and the container that gives it the lists. They share a network
    that nothing else is on."""

    def start(self):
        self.net = self.run("--network", "none", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                            "--entrypoint", "sleep", self.image, "infinity")
        helper = docker("build", "-q", str(ROOT / "helper")).strip()
        self.server = self.run("--network", f"container:{self.net}", "--cap-drop", "ALL", "--read-only",
                               "-v", f"{self.settings}:/settings", "-e", "BOUNCER_KEY=secret",
                               "--entrypoint", "helper", helper, "lists")
        self.id = self.start_bouncer("-e", "LISTS_PORT=8080", "-e", "LISTS_EVERY=1")

    def start_bouncer(self, *args):
        key = hashlib.sha256(b"secret proxy 192.168.1.20").hexdigest()  # as in setup.sh
        return self.run_bouncer("--network", f"container:{self.net}", "-e", "LAPI_ADDRESS=127.0.0.1",
                                "-e", "LAPI_PORT=8081", "-e", f"BOUNCER_KEY={key}", *args)

    def write(self, name, text):
        new = self.settings / "new"
        new.write_text(text)
        new.rename(self.settings / name)

    def publish(self, version, lines):
        super().publish(self.version(version), lines)

    def version(self, name):
        return hashlib.sha256(name.encode()).hexdigest()

    def says(self):
        """The version that it said it blocks when it last asked."""
        text = self.read("proxies-asked")
        return text and json.loads(text)["proxy-192.168.1.20"]["blocked"]

    def turned(self):
        """Whom it said it turned away."""
        kept = json.loads(self.read("blocked-proxies") or "{}").get("proxy-192.168.1.20", {}).get("all") or []
        return {(t["by"], t["address"]) for t in kept if t["packets"] > 0}

    def tables(self):
        return docker("exec", self.net, "nft", "list", "tables")

    def logs(self):
        done = subprocess.run(["docker", "logs", self.id], capture_output=True, text=True)
        return done.stdout + done.stderr


def check_proxy(b):
    b.expect("a proxy without a plugin next to Silo", lambda: "crowdsec6-silo" in b.tables())
    time.sleep(3)
    b.expect("that's nothing to complain about", lambda: b.logs() == "")
    b.write("proxies", "proxy-192.168.1.20\n")
    b.expect("it asks", lambda: b.says() == "")
    b.publish("one", SMALL)
    b.expect("a list is loaded", lambda: b.says() == b.version("one"))
    b.expect("it has every kind of entry", lambda: all(part in b.blocked() for part in
             ("203.0.113.9", "198.51.100.0", "2a00:1450::", "ip saddr @s1", "ip6 saddr @s2", "chain forward")))
    b.publish("two", ["203.0.113.20"])
    b.expect("a new version is loaded", lambda: b.says() == b.version("two") and "203.0.113.20" in b.blocked()
             and "203.0.113.9" not in b.blocked())
    b.expect("it isn't loaded again each time", lambda: b.logs().count("Loaded") == 2)

    b.publish("local", ["127.0.0.6"])
    b.expect("a list with someone who visits", lambda: b.says() == b.version("local"))
    b.expect("only who's banned or listed is kept out", lambda: (b.visit("127.0.0.7"), b.visit("127.0.0.5", True),
             b.visit("127.0.0.6")) == (True, False, False))
    b.expect("it tells Silo's machine who that was", lambda: b.turned() == {("ban", "127.0.0.5"), ("list", "127.0.0.6")})
    b.publish("two", ["203.0.113.20"])
    b.expect("the next version", lambda: b.says() == b.version("two"))
    b.expect("they're kept", lambda: len(b.turned()) == 2)
    loads = b.logs().count("Loaded")

    docker("exec", b.net, "nft", "flush", "ruleset")
    b.expect("something else emptied the firewall", lambda: b.logs().count("Loaded") == loads + 1 and "203.0.113.20" in b.blocked())
    b.memory.write_text(SPACE.format(90_000))
    b.publish("three", ["203.0.113.30"])
    b.expect("not enough memory", lambda: "enough free memory" in b.logs())
    b.expect("the old version stays", lambda: b.says() == b.version("two") and "203.0.113.20" in b.blocked())
    b.memory.write_text(SPACE.format(8_000_000))
    b.publish("four", ["203.0.113.40"])
    b.expect("enough memory again", lambda: b.says() == b.version("four"))

    docker("stop", "-t", "1", b.server)
    b.expect("Silo's machine is gone", lambda: "Couldn't get the blocklists" in b.logs())
    b.expect("the list stays", lambda: "203.0.113.40" in b.blocked())
    docker("restart", b.id)
    b.expect("also after a restart", lambda: "203.0.113.40" in b.blocked())
    docker("exec", b.id, "touch", "-d", f"@{int(time.time()) - 172900}", "/lists/blocklist")
    b.expect("for 2 days", lambda: "silo-blocklists" not in b.tables())
    docker("start", b.server)
    b.expect("Silo's machine is back", lambda: b.says() == b.version("four"))
    b.write("proxies", "proxy-192.168.1.21\n")
    b.expect("the proxy was removed", lambda: "doesn't accept" in b.logs() and "silo-blocklists" not in b.tables())
    b.write("proxies", "proxy-192.168.1.20\n")
    b.expect("and is back", lambda: "203.0.113.40" in b.blocked())
    b.write("proxies-off", "proxy-192.168.1.20\n")
    b.expect("the lists are switched off there", lambda: b.says() == "" and "silo-blocklists" not in b.tables())
    b.expect("bans still work", lambda: "crowdsec6-silo" in b.tables())
    b.write("proxies-off", "")
    b.expect("and on again", lambda: "203.0.113.40" in b.blocked())
    (b.settings / "blocklist").unlink()
    b.expect("all lists were removed", lambda: "silo-blocklists" not in b.tables())

    b.publish("many", MANY)
    b.expect("a big one takes a while", lambda: "silo-blocklists" in b.tables())
    started = time.time()
    docker("stop", b.id)
    b.expect(f"stops in time, after {time.time() - started:.0f} s", lambda: time.time() - started < 9)
    b.expect("nothing is left", lambda: b.tables() == "")
    b.id = b.start_bouncer()
    b.expect("a command from before v0.8.0", lambda: "crowdsec6-silo" in b.tables())
    b.expect("doesn't get lists", lambda: "lists.sh" not in docker("top", b.id, "-eo", "pid,args"))
    return b.ok


# Every second address, so that no two make a range.
MANY = [f"{20 + (i >> 23)}.{i >> 15 & 255}.{i >> 7 & 255}.{i % 128 * 2}" for i in range(2_000_000)]


def check(b):
    # A table without rules is one that's still loading.
    one_table = lambda: docker("exec", b.id, "nft", "-t", "list", "ruleset").count("ip saddr @s1 ") == 2 and \
        docker("exec", b.id, "nft", "list", "tables").count("silo-blocklists") == 1
    b.expect("blocking is on", lambda: b.read("bouncer") == "on")
    b.publish("one", [*SMALL, "203.0.113.10; add table inet oops", "} add table inet oops {"])
    b.expect("a list is loaded", lambda: b.read("blocklist-applied") == "# one")
    text = b.blocked()
    b.expect("it has every kind of entry", lambda: all(part in text for part in
             ("203.0.113.9", "198.51.100.0", "2a00:1450::", "ip saddr @s1", "ip6 saddr @s2", "chain forward")))
    b.expect("nothing else got in", lambda: "oops" not in docker("exec", b.id, "nft", "list", "ruleset"))
    b.publish("two", ["203.0.113.20"])
    b.expect("a new version is loaded", lambda: b.read("blocklist-applied") == "# two")
    b.expect("it replaced the old one", lambda: one_table() and "203.0.113.20" in b.blocked()
             and "203.0.113.9" not in b.blocked())

    b.publish("local", ["127.0.0.6"])
    b.expect("a list with someone who visits", lambda: b.read("blocklist-applied") == "# local")
    b.expect("only who's banned or listed is kept out", lambda: (b.visit("127.0.0.7"), b.visit("127.0.0.5", True),
             b.visit("127.0.0.6")) == (True, False, False))
    b.expect("it writes down who that was", lambda: {tuple(line.split()[:2]) for line in (b.read("blocked") or "").splitlines()}
             == {("ban", "127.0.0.5"), ("list", "127.0.0.6")}, 75)
    b.publish("two", ["203.0.113.20"])
    b.expect("the next version", lambda: b.read("blocklist-applied") == "# two")

    b.memory.write_text(SPACE.format(90_000))
    b.publish("three", ["203.0.113.30"])
    b.expect("not enough memory", lambda: b.read("blocklist-failed") == "memory 100")
    b.expect("the old version stays", lambda: one_table() and "203.0.113.20" in b.blocked()
             and b.read("blocklist-applied") == "# two")
    b.memory.write_text(SPACE.format(8_000_000))
    b.publish("four", ["203.0.113.40"])
    b.expect("enough memory again", lambda: b.read("blocklist-applied") == "# four"
             and b.read("blocklist-failed") is None)

    loading = lambda: "set s3 " in docker("exec", b.id, "nft", "-t", "list", "ruleset") and \
        b.read("blocklist-applied") != "# many"
    b.publish("many", MANY)
    b.expect("a big one takes a while", loading)
    (b.settings / "blocking").write_text("off\n")
    b.expect("blocking can be turned off meanwhile", lambda: b.read("bouncer") == "off" and not b.blocked(), 8)
    b.expect("that isn't a problem", lambda: b.read("blocklist-failed") is None and b.read("blocklist-applied") is None)
    (b.settings / "blocking").write_text("on\n")
    b.expect("and on again", loading)
    b.publish("five", ["203.0.113.50"])
    b.expect("a newer version doesn't have to wait", lambda: b.read("blocklist-applied") == "# five", 8)
    b.expect("only that one is left", lambda: one_table() and "203.0.113.50" in b.blocked())
    b.publish("many", MANY)
    b.expect("the big one again", loading)
    started = time.time()
    docker("stop", b.id)
    b.expect(f"stops in time, after {time.time() - started:.0f} s", lambda: time.time() - started < 9)
    docker("start", b.id)
    b.expect("the big one is loaded", lambda: b.read("blocklist-applied") == "# many", 180)
    b.expect("nothing else is left", one_table)
    return b.ok


def main():
    ok = True
    for kind, run in (Bouncer, check), (Proxy, check_proxy):
        print(f"== {kind.__name__}", flush=True)
        with tempfile.TemporaryDirectory() as folder:
            pathlib.Path(folder).chmod(0o755)
            b = kind(pathlib.Path(folder))
            try:
                ok &= run(b)
            finally:
                b.remove()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
