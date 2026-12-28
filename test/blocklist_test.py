#!/usr/bin/env python3
"""Check how the bouncer's container loads the plugin's blocklists.

Needs Docker. The container has no network, and a firewall of its own, so nothing on this
machine is blocked. A stand-in takes the place of CrowdSec's bouncer, which needs CrowdSec.
"""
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
        stand_in = folder / "bouncer"
        stand_in.write_text("#!/bin/sh\nexec sleep infinity\n")
        stand_in.chmod(0o755)
        image = docker("build", "-q", str(ROOT / "bouncer")).strip()
        self.id = docker("run", "-d", "--network", "none", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                         "--cap-add", "NET_RAW", "-v", f"{self.settings}:/settings",
                         "-v", f"{self.memory}:/proc/meminfo:ro",
                         "-v", f"{stand_in}:/usr/local/bin/crowdsec-firewall-bouncer:ro", image).strip()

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

    def expect(self, name, true, within=15):
        end = time.time() + within
        while not (passed := true()) and time.time() < end:
            time.sleep(0.2)
        self.ok &= passed
        print(f"{'PASS' if passed else 'FAIL'}  {name}", flush=True)
        if not passed:
            print(docker("logs", "--tail", "20", self.id), self.blocked()[:2000])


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

    b.memory.write_text(SPACE.format(90_000))
    b.publish("three", ["203.0.113.30"])
    b.expect("not enough memory", lambda: b.read("blocklist-failed") == "memory 100")
    b.expect("the old version stays", lambda: one_table() and "203.0.113.20" in b.blocked()
             and b.read("blocklist-applied") == "# two")
    b.memory.write_text(SPACE.format(8_000_000))
    b.publish("four", ["203.0.113.40"])
    b.expect("enough memory again", lambda: b.read("blocklist-applied") == "# four"
             and b.read("blocklist-failed") is None)

    # Every second address, so that no two make a range.
    many = [f"{20 + (i >> 23)}.{i >> 15 & 255}.{i >> 7 & 255}.{i % 128 * 2}" for i in range(2_000_000)]
    loading = lambda: "set s3 " in docker("exec", b.id, "nft", "-t", "list", "ruleset") and \
        b.read("blocklist-applied") != "# many"
    b.publish("many", many)
    b.expect("a big one takes a while", loading)
    (b.settings / "blocking").write_text("off\n")
    b.expect("blocking can be turned off meanwhile", lambda: b.read("bouncer") == "off" and not b.blocked(), 8)
    b.expect("that isn't a problem", lambda: b.read("blocklist-failed") is None and b.read("blocklist-applied") is None)
    (b.settings / "blocking").write_text("on\n")
    b.expect("and on again", loading)
    b.publish("five", ["203.0.113.50"])
    b.expect("a newer version doesn't have to wait", lambda: b.read("blocklist-applied") == "# five", 8)
    b.expect("only that one is left", lambda: one_table() and "203.0.113.50" in b.blocked())
    b.publish("many", many)
    b.expect("the big one again", loading)
    started = time.time()
    docker("stop", b.id)
    b.expect(f"stops in time, after {time.time() - started:.0f} s", lambda: time.time() - started < 9)
    docker("start", b.id)
    b.expect("the big one is loaded", lambda: b.read("blocklist-applied") == "# many", 180)
    b.expect("nothing else is left", one_table)
    return b.ok


def main():
    with tempfile.TemporaryDirectory() as folder:
        pathlib.Path(folder).chmod(0o755)
        b = Bouncer(pathlib.Path(folder))
        try:
            return 0 if check(b) else 1
        finally:
            docker("run", "--rm", "-v", f"{b.settings}:/settings", "--entrypoint", "sh",
                   docker("inspect", "-f", "{{.Image}}", b.id).strip(), "-c", "rm -rf /settings/*")
            subprocess.run(["docker", "rm", "-fv", b.id], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
