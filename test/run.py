#!/usr/bin/env python3
"""Replay the lines from lines.py through CrowdSec and check who gets banned.

Needs Docker and internet access. Uses the CrowdSec version, parsers and rule files
named in docker-compose.yml, in a temporary container that blocks nothing. The
allowlist is a fresh one from setup.sh, not the one you use.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

from lines import ALLOW, CASES, Case, replay_log

ROOT = pathlib.Path(__file__).resolve().parent.parent


def docker(*args, **kwargs):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def make_allowlist(folder):
    """Run setup.sh with stand-ins that do nothing, just for the file it writes."""
    (folder / "crowdsec/parsers").mkdir(parents=True)
    for name in ("setup.sh", ".env.example"):
        shutil.copy(ROOT / name, folder)
    for name in ("bin/docker", "check.sh"):
        path = folder / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("#!/bin/sh\necho running\n")
        path.chmod(0o755)
    args = [arg for address in ALLOW for arg in ("--allow", address)]
    subprocess.run([folder / "setup.sh", "--no-input", "--container", "test", *args],
                   check=True, stdout=subprocess.DEVNULL,
                   env={**os.environ, "PATH": f"{folder}/bin:{os.environ['PATH']}"})


def start(folder, *options):
    compose = (ROOT / "docker-compose.yml").read_text()
    image = re.search(r"image: (crowdsecurity/crowdsec:\S+)", compose).group(1)
    parsers = re.search(r'PARSERS: "(.+)"', compose).group(1)
    mounts = re.findall(r"- \./(crowdsec/(?:parsers/|scenarios:|start\.sh:|problems\.sh:)\S+)", compose)
    allowlist = re.search(r"source: \./(\S+)\n\s+target: (\S+)", compose)
    if len(mounts) < 3 or not allowlist:
        raise RuntimeError("no rule files found in docker-compose.yml")
    make_allowlist(folder)
    args = ["-e", f"PARSERS={parsers}", "-e", "DISABLE_ONLINE_API=true",
            "-e", "CROWDSEC_BYPASS_DB_VOLUME_CHECK=TRUE", "--tmpfs", "/settings", "--entrypoint", "sh"]
    for mount in mounts:
        if not (ROOT / mount.split(":")[0]).exists():
            raise RuntimeError(f"missing rule file: {mount.split(':')[0]}")
        args += ["-v", f"{ROOT}/{mount}"]
    args += ["-v", f"{folder / allowlist.group(1)}:{allowlist.group(2)}:ro"]
    print(image, flush=True)
    return docker("run", "-d", *options, *args, image, "/silo/start.sh").strip()


def wait_ready(container):
    for _ in range(60):
        try:
            docker("exec", container, "cscli", "lapi", "status")
            return
        except RuntimeError:
            time.sleep(2)
    raise RuntimeError("CrowdSec did not become ready")


def alerts_after(container, log, expected):
    """All alerts after reading this log. CrowdSec can lose the last ones when it stops at the end
    of a file, so if some of the expected addresses are missing, it gets to read it again."""
    for _ in range(3):
        read(container, log)
        alerts = json.loads(docker("exec", container, "cscli", "alerts", "list",
                                   "-l", "0", "-o", "json")) or []
        missing = expected - {alert["source"]["value"] for alert in alerts}
        if not missing:
            break
        print(f"NOTE  no alert yet for {', '.join(sorted(missing))}", flush=True)
    return alerts


def read(container, log):
    docker("exec", "-i", container, "sh", "-c", "cat > /tmp/silo.log", input=log)
    docker("exec", container, "crowdsec", "-c", "/etc/crowdsec/config.yaml", "-no-api",
           "-dsn", "file:///tmp/silo.log", "-type", "silo")


def replay(container):
    expected = set().union(*(case.sources() for case in CASES if case.expect))
    alerts = alerts_after(container, replay_log(), expected)
    active = json.loads(docker("exec", container, "cscli", "decisions", "list",
                               "-o", "json")) or []
    rules = {}
    for alert in alerts:
        rules.setdefault(alert["source"]["value"], set()).add(
            alert["scenario"].removeprefix("local/"))
    banned = {d["value"] for alert in active for d in alert["decisions"]}
    return rules, banned


def check(rules, banned):
    ok = True
    for case in CASES:
        want = {case.expect} if case.expect else set()
        sources = case.sources()
        got = set().union(*(rules.get(source, set()) for source in sources))
        hit = sources & banned
        passed = got == want and hit == (sources if want else set())
        ok &= passed
        detail = ", ".join(sorted(got)) or "no alert"
        detail += ", banned " + ", ".join(sorted(hit)) if hit else ", not banned"
        print(f"{'PASS' if passed else 'FAIL'}  {case.name}: {detail}"
              + ("" if passed else f" (expected {case.expect or 'no ban'})"))
    for ip in sorted((set(rules) | banned) - set().union(*(case.sources() for case in CASES))):
        ok = False
        print(f"FAIL  unexpected address {ip}")
    return ok


def set_limits(container, limits):
    """Like the plugin's helper."""
    docker("exec", "-i", container, "sh", "-c", "cat > /settings/limits", input=limits)
    for _ in range(60):
        if docker("exec", container, "sh", "-c", "cat /settings/applied") == limits:
            break
        time.sleep(1)
    else:
        raise RuntimeError("CrowdSec did not apply the new limits")
    wait_ready(container)


def check_slow(container):
    """A lower limit for slow guessing, set in the plugin."""
    docker("exec", container, "cscli", "decisions", "delete", "--all")
    set_limits(container, "attempts=5\nseconds=14400\nslow=5\n")
    over = Case("more than 5", "198.51.100.30", 9, gap=120)
    six = Case("more than 5, IPv6", "2001:db8:a::7", 9, gap=120)
    under = Case("5", "198.51.100.31", 5, gap=120)
    alerts_after(container, replay_log([over, six, under]), over.sources() | six.sources())
    alerts = json.loads(docker("exec", container, "cscli", "decisions", "list", "-o", "json")) or []
    got = {ban["value"]: ban["scenario"].removeprefix("local/") for alert in alerts for ban in alert["decisions"]}
    ok = True
    for case, want in ((over, "silo-slow-bf"), (six, "silo-slow-bf-ipv6"), (under, None)):
        rule = got.get(case.sources().pop())
        ok &= rule == want
        print(f"{'PASS' if rule == want else 'FAIL'}  slow guessing with another limit, {case.name}: {rule or 'not banned'}")
    return ok


def check_longer(container):
    """Ban the same addresses again and again, with longer bans turned on in the plugin."""
    def cscli(*args):
        return docker("exec", container, "cscli", *args)

    once = Case("both rules at once", "198.51.100.10", 30)
    six = Case("IPv6", "2001:db8:9::7", 12)
    unbanned = Case("unbanned on the page after the second ban", "198.51.100.11", 12)
    old = Case("banned before it was turned on", "203.0.113.10", 12)
    cscli("decisions", "delete", "--all")
    set_limits(container, f"attempts=10\nseconds=14400\nslow=20\nsecond=86400\nthird=604800\nsince={int(time.time()) + 1}\n")
    got = {}
    for turn in range(4):
        for _ in range(2):  # while a ban runs, there's no second one that would count
            read(container, replay_log([once, six, unbanned, old]))
        for alert in json.loads(cscli("decisions", "list", "-l", "0", "-o", "json")):
            for ban in alert["decisions"]:
                hours = int(re.match(r"(\d+)h", ban["duration"]).group(1)) + 1
                got.setdefault(ban["value"], []).append(hours)
        cscli("decisions", "delete", "--all")
        if turn == 1:  # like helper/changes.go
            cscli("decisions", "add", "--ip", unbanned.ip, "--duration", "1s",
                  "--type", "unbanned", "--reason", "Unbanned in Silo")
        time.sleep(2)
    ok = True
    for case, want in ((once, [4, 24, 168, 168]), (six, [4, 24, 168, 168]),
                       (unbanned, [4, 24, 24, 168]), (old, [4, 24, 168, 168])):
        hours = got.get(case.sources().pop())
        ok &= hours == want
        print(f"{'PASS' if hours == want else 'FAIL'}  longer bans, {case.name}: {hours} hours"
              + ("" if hours == want else f" (expected {want})"))
    return ok


def main():
    with tempfile.TemporaryDirectory() as folder:
        return test(pathlib.Path(folder))


def test(folder):
    container = start(folder)
    try:
        wait_ready(container)
        ok = check(*replay(container))
        ok &= check_longer(container)
        return 0 if check_slow(container) and ok else 1
    except Exception:
        logs = subprocess.run(["docker", "logs", "--tail", "40", container],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(logs.stdout, file=sys.stderr)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", container], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
