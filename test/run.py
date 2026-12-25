#!/usr/bin/env python3
"""Replay the lines from lines.py through CrowdSec and check who gets banned.

Needs Docker and internet access. Uses the CrowdSec version, parsers and rule files
named in docker-compose.yml, in a temporary container that blocks nothing.
"""
import json
import pathlib
import re
import subprocess
import sys
import time

from lines import CASES, replay_log

ROOT = pathlib.Path(__file__).resolve().parent.parent


def docker(*args, **kwargs):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def start():
    compose = (ROOT / "docker-compose.yml").read_text()
    image = re.search(r"image: (crowdsecurity/crowdsec:\S+)", compose).group(1)
    parsers = re.search(r'PARSERS: "(.+)"', compose).group(1)
    mounts = re.findall(r"- \./(crowdsec/(?:parsers|scenarios)/\S+)", compose)
    if not mounts:
        raise RuntimeError("no rule files found in docker-compose.yml")
    args = ["-e", f"PARSERS={parsers}", "-e", "DISABLE_ONLINE_API=true",
            "-e", "CROWDSEC_BYPASS_DB_VOLUME_CHECK=TRUE"]
    for mount in mounts:
        if not (ROOT / mount.split(":")[0]).is_file():
            raise RuntimeError(f"missing rule file: {mount.split(':')[0]}")
        args += ["-v", f"{ROOT}/{mount}"]
    print(f"{image}, {len(mounts)} rule files", flush=True)
    return docker("run", "-d", *args, image).strip()


def wait_ready(container):
    for _ in range(60):
        try:
            docker("exec", container, "cscli", "lapi", "status")
            return
        except RuntimeError:
            time.sleep(2)
    raise RuntimeError("CrowdSec did not become ready")


def replay(container):
    docker("exec", "-i", container, "sh", "-c", "cat > /tmp/silo.log", input=replay_log())
    docker("exec", container, "crowdsec", "-c", "/etc/crowdsec/config.yaml", "-no-api",
           "-dsn", "file:///tmp/silo.log", "-type", "silo")
    alerts = json.loads(docker("exec", container, "cscli", "alerts", "list",
                               "-l", "0", "-o", "json")) or []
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
        got = rules.get(case.ip, set())
        passed = got == want and (case.ip in banned) == bool(want)
        ok &= passed
        detail = ", ".join(sorted(got)) or "no alert"
        detail += ", banned" if case.ip in banned else ", not banned"
        print(f"{'PASS' if passed else 'FAIL'}  {case.name}: {detail}"
              + ("" if passed else f" (expected {case.expect or 'no ban'})"))
    for ip in sorted((set(rules) | banned) - {case.ip for case in CASES}):
        ok = False
        print(f"FAIL  unexpected address {ip}")
    return ok


def main():
    container = start()
    try:
        wait_ready(container)
        return 0 if check(*replay(container)) else 1
    except Exception:
        logs = subprocess.run(["docker", "logs", "--tail", "40", container],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(logs.stdout, file=sys.stderr)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", container], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
