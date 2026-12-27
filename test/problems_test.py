#!/usr/bin/env python3
"""Cause every problem that crowdsec/problems.sh looks for, and check that it's found.

Needs Docker and internet access. CrowdSec runs in a temporary container that blocks nothing,
next to a stand-in for Docker's API.
"""
import datetime
import http.server
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.parse

NAME = "crowdsec-for-silo-problems-test"
GATEWAY = "172.30.0.1"


def serve():
    """The parts of Docker's API that problems.sh uses, from the files in /docker."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            path = pathlib.Path("/docker", *url.path.strip("/").split("/"))
            if path.name == "json":
                path = path.parent.with_name(path.parent.name + ".json")
            if not path.is_file():
                self.send_error(500 if path.name == "logs" else 404)
                return
            body = path.read_bytes()
            if path.name == "logs":
                since = int(urllib.parse.parse_qs(url.query)["since"][0])
                body = b"".join(frame(line) for line in body.splitlines(True) if when(line) >= since)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    http.server.ThreadingHTTPServer(("", 2375), Handler).serve_forever()


def frame(line):
    """Docker puts 8 bytes before each line: where it was written to, and its length."""
    return b"\x01\0\0\0" + len(line).to_bytes(4, "big") + line


def when(line):
    return datetime.datetime.fromisoformat(line.split(b" ")[0].decode()).timestamp()


def stamp(ago):
    at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=ago)
    return at.strftime("%Y-%m-%dT%H:%M:%S.%f000Z")


def request(ago, ip="203.0.113.5", status=200, name="getHome", path="/api/v2/home"):
    return (f'{stamp(ago)} time={stamp(ago)[:23]}Z level=INFO msg="apiv2 request" component=apiv2 request_id=x '
            f'operation_id={name} method=POST path_pattern={path} status={status} client_ip={ip}\n')


def wrong(ago, ip="203.0.113.5"):
    return request(ago, ip, 401, "login", "/api/v2/auth/login")


def refused(ago, ip="203.0.113.5", username="x"):
    return (f'{stamp(ago)} time={stamp(ago)[:23]}Z level=INFO msg="password sign-in refused" component=auth '
            f'reason="wrong password" username="{username}" client_ip={ip}\n')


def as_json(ago, ip, message, **more):
    return f"{stamp(ago)} " + json.dumps({"time": stamp(ago)[:23] + "Z", "level": "INFO", "msg": message,
                                          **more, "client_ip": ip}, separators=(",", ":")) + "\n"


def docker(*args, **kwargs):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


class Setup:
    def __init__(self, folder, crowdsec):
        self.folder, self.crowdsec, self.ok = folder, crowdsec, True
        self.me = docker("inspect", "--format", "{{.Id}}", crowdsec).strip()
        # start.sh runs the real one every minute, which would get in the way.
        self.sh("sed 's|/tmp/problems|/tmp/try|; s|/settings/problems|/tmp/found|g' /silo/problems.sh > /tmp/problems.sh")
        self.reset()

    def write(self, name, what):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(what if isinstance(what, str) else json.dumps(what))

    def silo(self, status="running", created=90000, id="a1"):
        self.write("containers/test.json", {
            "Id": id, "Created": stamp(created), "State": {"Status": status},
            "NetworkSettings": {"Networks": {"one": {"Gateway": GATEWAY, "IPv6Gateway": ""},
                                             "two": {"Gateway": "", "IPv6Gateway": "fd00::1"}}}})

    def containers(self, *others, api="127.0.0.1"):
        ports = [{"IP": api, "PrivatePort": 8080, "PublicPort": 8081, "Type": "tcp"},
                 {"PrivatePort": 6060, "Type": "tcp"}]
        self.write("containers.json", [{"Id": self.me, "Names": ["/crowdsec"], "Image": "crowdsec", "Ports": ports},
                                       *({"Id": name, "Names": ["/" + name], "Image": image, "Ports": []}
                                         for name, image in others)])

    def log(self, *lines):
        self.write("containers/test/logs", "".join(lines))

    def reset(self):
        self.write("_ping", "OK")
        self.silo()
        self.containers()
        self.log(request(60))

    def sh(self, script, text=""):
        return docker("exec", "-i", self.crowdsec, "sh", "-c", script, input=text)

    def expect(self, name, *want, forget=True, mode=""):
        """What's found. The file is what the helper reads."""
        if forget:
            self.sh("rm -f /tmp/try/log /tmp/try/read /tmp/try/id")
        out = self.sh(f"sh /tmp/problems.sh {mode} 2>/tmp/complaints")
        complaints = self.sh("cat /tmp/complaints")  # they would fill CrowdSec's log
        got = out.splitlines() if mode else self.sh("cat /tmp/found").splitlines()
        passed = len(got) == len(want) and all(g == w or w.endswith("*") and g.startswith(w[:-1])
                                               for g, w in zip(got, want))
        passed &= not complaints
        self.ok &= passed
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {', '.join(got) or 'no problems'}"
              + ("" if passed else f" (expected {', '.join(want) or 'none'}) {complaints}"), flush=True)


def check(s):
    for _ in range(60):
        found = s.sh("[ ! -e /settings/problems ] || echo yes")
        if found:
            break
        time.sleep(1)
    s.ok &= bool(found)
    print(f"{'PASS' if found else 'FAIL'}  start.sh runs it")
    s.expect("all is well")
    s.expect("all is well, for check.sh", mode="now")

    # A second CrowdSec must not take the first one's ports. The first one has its own already, so
    # the second one gets others here.
    config = "/etc/crowdsec/config.yaml"
    s.sh(f"cp {config} /tmp/config; yq -i '.prometheus.listen_port = 6070 | .pprof.listen_port = 6093' {config}")
    for name, run, want in (("CrowdSec's own command, to see that this test works", "cscli explain -f - --type silo", True),
                            ("problems.sh", "sh /silo/problems.sh explain", False)):
        opened = s.sh(f"echo x | {run} >/dev/null 2>&1 & while kill -0 $! 2>/dev/null; do netstat -ltn; sleep 0.1; done")
        for port in (6070, 6093):
            passed = (f":{port} " in opened) == want
            s.ok &= passed
            print(f"{'PASS' if passed else 'FAIL'}  port {port} is {'' if want else 'not '}opened by {name}")
    s.sh(f"cat /tmp/config > {config}")

    print("Silo's container")
    (s.folder / "_ping").unlink()
    s.expect("Docker can't be reached", "no-docker")
    s.reset()
    (s.folder / "containers/test.json").unlink()
    s.expect("no container with that name", "no-container test ")
    silo = "ghcr.io/silo-server/silo-server:latest"
    s.containers(("db", "postgres"), ("media", silo))
    s.expect("there's another one that is Silo", "no-container test media")
    s.containers(("media", silo), ("media2", silo))
    s.expect("there are two", "no-container test ")
    s.reset()
    s.silo("exited")
    s.expect("stopped", "container-stopped test ")
    s.containers(("media", silo))
    s.expect("stopped, and there's another one", "container-stopped test media")
    s.reset()
    (s.folder / "containers/test/logs").unlink()
    s.expect("Docker can't read its log", "no-log test")

    print("Silo's log")
    s.reset()
    s.log(f"{stamp(60)} starting\n")
    s.expect("no requests", "no-requests *")
    s.log(f"{stamp(60)} starting\n", request(90000))
    s.expect("none for a day", "no-requests *")
    s.log(wrong(60))
    s.expect("a wrong password that Silo only logs as a request", "other-apps")
    s.log(refused(61), wrong(60))
    s.expect("a wrong password that it logs both ways")
    s.log(refused(4000), wrong(60))
    s.expect("the other line is an old one", "other-apps")
    s.log(as_json(61, "203.0.113.5", "password sign-in refused"),
          as_json(60, "203.0.113.5", "apiv2 request", status=401, path_pattern="/api/v2/auth/login"))
    s.expect("the same as JSON")
    s.log(as_json(60, "203.0.113.5", "apiv2 request", status=401, path_pattern="/api/v2/auth/login"))
    s.expect("JSON, only the request", "other-apps")
    for name, ip in (("Docker's address", GATEWAY), ("Docker's IPv6 address", "fd00::1")):
        s.log(refused(61, ip), wrong(60, ip))
        s.expect(name, "hidden-addresses")
    s.log(request(60, GATEWAY))
    s.expect("Docker's address, but nobody signed in")
    s.log(as_json(61, GATEWAY, "password sign-in refused"), request(60))
    s.expect("Docker's address in JSON", "hidden-addresses")
    s.log(refused(61, username=f'\\" client_ip={GATEWAY} '), wrong(60))
    s.expect("Docker's address in a name that someone typed")

    print("only the new part of the log")
    s.log(wrong(3600), request(60))
    s.expect("before", "other-apps")
    s.log(request(30))
    s.expect("remembers what it read before", "other-apps", forget=False)
    s.log(request(30), refused(1), wrong(0))
    s.expect("reads what's new", forget=False)
    s.log(wrong(3600), request(60))
    s.expect("before", "other-apps")
    s.silo(id="b2", created=60)
    s.log(request(30))
    s.expect("Silo has a new container", forget=False)

    print("CrowdSec")
    s.reset()
    s.containers(api="100.64.0.5")
    s.expect("its API is only open to a VPN")
    s.containers(api="0.0.0.0")
    s.expect("its API is open to everyone", "open-api 0.0.0.0 8081")
    s.containers(api="::")
    s.expect("the same with IPv6", "open-api :: 8081")
    s.reset()
    rule = "/etc/crowdsec/scenarios/silo-bf.yaml"
    s.sh(f"cp {rule} /tmp/rule; sed -i 's/^capacity: .*/capacity: 4/' {rule}")
    s.expect("another limit")
    s.sh(f"sed -i 's/^leakspeed: .*/leakspeed: 1s/' {rule}")
    s.expect("a changed rule", "rules-changed silo-bf.yaml")
    s.expect("a changed rule, for check.sh", "rules-changed silo-bf.yaml", mode="now")
    s.sh(f"rm {rule}")
    s.expect("a missing rule", "rules-changed silo-bf.yaml", "not-counted")
    s.sh(f"cp /tmp/rule {rule}")
    s.expect("the rule is back")

    own, config = "/etc/crowdsec/profiles.yaml.local", "/etc/crowdsec/config.yaml.local"
    s.sh(f"cp /etc/crowdsec/profiles.yaml {own}; printf 'db_config:\\n  flush:\\n    max_items: 9000\\n' > {config}")
    s.expect("own settings, but none from the page")
    s.sh("printf 'attempts=5\\nseconds=3600\\n' > /settings/limits")
    s.expect("own ban length", f"own-profiles {own}")
    s.sh("printf 'attempts=5\\nseconds=3600\\nsecond=86400\\nthird=604800\\nsince=1\\n' > /settings/limits")
    s.expect("own settings for how long bans are remembered", f"own-profiles {own}", f"own-config {config}")
    s.sh(f"rm {own} {config} /settings/limits")

    allow = "/etc/crowdsec/parsers/s02-enrich/mine.yaml"
    for name, cidr, want in (("everyone is on an allowlist", '"0.0.0.0/0", "::/0"', ["nobody-banned"]),
                             ("everyone with IPv4", '"0.0.0.0/0"', ["nobody-banned"]),
                             ("a small range", '"192.0.2.0/24"', [])):
        s.sh(f"cat > {allow}", f"name: test/mine\nwhitelist:\n  reason: mine\n  cidr: [{cidr}]\n")
        s.expect(name, *want)
    s.sh(f"cat > {allow}", "name: test/mine\nwhitelist: [\n")
    s.expect("CrowdSec can't read its rules", "not-tried")
    s.sh(f"rm {allow}")
    s.expect("fixed")
    return s.ok


def main():
    import run
    root = pathlib.Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        (folder / "docker").mkdir()
        folder.chmod(0o755)
        docker("network", "create", NAME)
        crowdsec = None
        try:
            docker("run", "-d", "--name", NAME, "--network", NAME, "--network-alias", "socket-proxy",
                   "-v", f"{root}/test:/test:ro", "-v", f"{folder}/docker:/docker:ro",
                   "python:3-alpine", "python", "-u", "/test/problems_test.py", "serve")
            crowdsec = run.start(folder / "setup", "--network", NAME, "-e", "SILO_CONTAINER=test")
            run.wait_ready(crowdsec)
            return 0 if check(Setup(folder / "docker", crowdsec)) else 1
        finally:
            subprocess.run(["docker", "rm", "-f", "-v", NAME, *filter(None, [crowdsec])], stdout=subprocess.DEVNULL)
            subprocess.run(["docker", "network", "rm", NAME], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(serve() if sys.argv[1:] == ["serve"] else main())
