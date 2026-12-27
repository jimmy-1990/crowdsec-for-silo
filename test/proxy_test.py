#!/usr/bin/env python3
"""Check proxy/silo-app.yaml against CrowdSec's own rules for web servers.

Needs Docker and internet access. Replays made-up nginx lines, first without the file and
then with it, in a temporary container that blocks nothing.
"""
import datetime
import json
import re
import subprocess
import sys

from run import ROOT, docker, wait_ready

NORMAL = {  # normal use, by address
    "203.0.113.1": ("lists that nobody made", "GET /api/v2/items/{}/favorite", 404),
    "203.0.113.2": ("expired tokens", "POST /api/v2/auth/refresh", 401),
    "203.0.113.3": ("looking through the library", "GET /api/v2/catalog/{}", 200),
    "203.0.113.4": ("Jellyfin app", "GET /Items/{}/ThemeMedia", 404),
    "203.0.113.5": ("Jellyfin app, signed out", "GET /users/{}/views", 401),
    "203.0.113.6": ("Jellyfin app, playing", "GET /Videos/{}/hls1/main/0", 200),
    "203.0.113.7": ("Audiobookshelf app", "GET /api/items/{}/cover", 404),
}
ATTACKS = {
    "198.51.100.1": ("wrong passwords", "POST /api/v2/auth/login", 401),
    "198.51.100.2": ("wrong passwords, Jellyfin app", "POST /Users/AuthenticateByName", 401),
    "198.51.100.3": ("wrong passwords, small letters", "POST /users/authenticatebyname", 401),
    "198.51.100.4": ("wrong passwords, Audiobookshelf app", "POST /login", 401),
    "198.51.100.8": ("creating accounts", "POST /api/v2/auth/signup", 403),
    "198.51.100.9": ("guessing password reset links", "POST /api/v2/password-resets/{}", 404),
    "198.51.100.5": ("scanner", "GET /{}/admin", 404),
    "198.51.100.6": ("scanner in the API's folder", "GET /api/{}.php", 404),
    "198.51.100.7": ("scanner looking for secrets", "GET /api/{}/.env", 404),
}
OTHER = {"192.0.2.1": ("another site on the proxy", "GET /api/v2/items/{}/favorite", 404)}
COUNT = 60


def log(cases):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return "".join(f'{ip} - - [{now}] "{request.format(f"x{i}")} HTTP/1.1" {status} 99 "-" "Mozilla/5.0"\n'
                   for i in range(COUNT) for ip, (_, request, status) in cases.items())


def banned(container):
    docker("exec", container, "cscli", "decisions", "delete", "--all")
    for name, cases in (("silo", {**NORMAL, **ATTACKS}), ("other", OTHER)):
        path = f"/tmp/{name}.access.log"
        docker("exec", "-i", container, "sh", "-c", f"cat > {path}", input=log(cases))
        docker("exec", container, "crowdsec", "-c", "/etc/crowdsec/config.yaml", "-no-api",
               "-dsn", f"file://{path}", "-type", "nginx")
    alerts = json.loads(docker("exec", container, "cscli", "decisions", "list", "-l", "0", "-o", "json")) or []
    found = {}
    for alert in alerts:
        for ban in alert["decisions"]:
            found.setdefault(ban["value"], set()).add(ban["scenario"].split("/")[-1])
    return found


def main():
    compose = (ROOT / "docker-compose.yml").read_text()
    image = re.search(r"image: (crowdsecurity/crowdsec:\S+)", compose).group(1)
    container = docker("run", "-d", "-e", "COLLECTIONS=crowdsecurity/nginx", "-e", "DISABLE_ONLINE_API=true",
                       "-e", "CROWDSEC_BYPASS_DB_VOLUME_CHECK=TRUE", image).strip()
    ok = True
    try:
        wait_ready(container)
        for turn in ("without", "with"):
            if turn == "with":
                docker("exec", "-i", container, "sh", "-c",
                       "cat > /etc/crowdsec/parsers/s02-enrich/silo-app.yaml",
                       input=(ROOT / "proxy/silo-app.yaml").read_text())
            found = banned(container)
            for ip, (name, _, _) in {**NORMAL, **ATTACKS, **OTHER}.items():
                rules = ", ".join(sorted(found.get(ip, ()))) or "not banned"
                # Some normal use isn't banned either way, and more of it may not be in the future.
                passed = (ip in found) == (ip not in NORMAL) or turn == "without" and ip in NORMAL
                ok &= passed
                print(f"{'PASS' if passed else 'FAIL'}  {turn} the exception, {name}: {rules}")
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", container], stdout=subprocess.DEVNULL)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
