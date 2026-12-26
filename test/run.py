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

from lines import ALLOW, CASES, replay_log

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


def start(folder):
    compose = (ROOT / "docker-compose.yml").read_text()
    image = re.search(r"image: (crowdsecurity/crowdsec:\S+)", compose).group(1)
    parsers = re.search(r'PARSERS: "(.+)"', compose).group(1)
    mounts = re.findall(r"- \./(crowdsec/(?:parsers/|scenarios:|start\.sh:)\S+)", compose)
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
    return docker("run", "-d", *args, image, "/silo/start.sh").strip()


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


def main():
    with tempfile.TemporaryDirectory() as folder:
        return test(pathlib.Path(folder))


def test(folder):
    container = start(folder)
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
