#!/usr/bin/env python3
"""Install into a temporary folder, break things, and see whether check.sh notices.

Needs Docker with the Compose plugin and internet access. Runs next to a stand-in Silo
container. The bouncer runs in the CrowdSec container's network, so the firewall of
this machine is not touched.
"""
import datetime
import os
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from lines import CASES, line, lines, refused
from run import ROOT, docker

PROJECT = f"silo-check-{os.getpid()}"
SILO = f"{PROJECT}-stand-in"
OVERRIDE = """services:
  crowdsec:
    networks:
      visitors:
        ipv4_address: 198.18.77.2
        ipv6_address: 2001:db8:77::2
  bouncer:
    network_mode: "service:crowdsec"
    environment:
      LAPI_PORT: 8080
networks:
  visitors:
    internal: true
    enable_ipv6: true
    ipam:
      config:
        - subnet: 198.18.77.0/24
        - subnet: 2001:db8:77::/48
"""


def sign_in(**changes):
    case = CASES[0]._replace(**changes)
    return line(case, datetime.datetime.now(datetime.timezone.utc))


def refusal(**changes):
    """What Silo writes for a wrong password in a Jellyfin or Audiobookshelf app."""
    case = CASES[0]._replace(**{"reason": "wrong password", **changes})
    return refused(case, datetime.datetime.now(datetime.timezone.utc))


class Check(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.dir = pathlib.Path(temp.name)
        for name in ("setup.sh", "check.sh", ".env.example", "docker-compose.yml"):
            shutil.copy(ROOT / name, cls.dir)
        for name in ("crowdsec", "bouncer", "helper"):
            shutil.copytree(ROOT / name, cls.dir / name,
                            ignore=shutil.ignore_patterns("silo-allowlist.yaml"))
        (cls.dir / "docker-compose.override.yml").write_text(OVERRIDE)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
            with socket.socket() as second:
                second.bind(("127.0.0.1", 0))
                helper_port = second.getsockname()[1]
        cls.environ = {**os.environ, "COMPOSE_PROJECT_NAME": PROJECT, "LAPI_PORT": str(port),
                       "HELPER_PORT": str(helper_port),
                       "DISABLE_ONLINE_API": "true"}
        cls.addClassCleanup(docker, "rm", "-f", SILO)
        cls.silo()
        cls.addClassCleanup(cls.compose, "--profile", "*", "down", "-v", "--rmi", "local")
        subprocess.run([cls.dir / "setup.sh", "--no-input", "--container", SILO],
                       check=True, env=cls.environ, stdout=subprocess.DEVNULL)
        cls.wait(lambda: "OK    CrowdSec is running" in cls.check()[1])
        # Only lines written after CrowdSec attached to the container are read.
        cls.wait(lambda: cls.log(sign_in()) or "is reading Silo's log" in cls.check()[1])

    @classmethod
    def compose(cls, *args):
        return docker("compose", *args, cwd=cls.dir, env=cls.environ)

    @classmethod
    def silo(cls, *lines):
        """Replace the stand-in with one that has logged only these lines."""
        subprocess.run(["docker", "rm", "-f", SILO], capture_output=True)
        docker("run", "-d", "--name", SILO, "alpine:3.22", "tail", "-f", "/dev/null")
        if lines:
            cls.log(*lines)

    @classmethod
    def log(cls, *lines):
        docker("exec", "-i", SILO, "sh", "-c", "cat > /proc/1/fd/1",
               input="".join(text + "\n" for text in lines))

    @classmethod
    def check(cls, *args):
        done = subprocess.run([cls.dir / "check.sh", *args], env=cls.environ, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return done.returncode, done.stdout

    @classmethod
    def wait(cls, ready):
        for _ in range(60):
            if ready():
                return
            time.sleep(2)
        raise RuntimeError(f"timed out, last check:\n{cls.check()[1]}")

    def assertCheck(self, code, *texts, args=()):
        got, output = self.check(*args)
        self.assertEqual(got, code, output)
        for text in texts:
            self.assertIn(text, output)

    def test_healthy_logs(self):
        good = {
            "rejected": sign_in(),
            "accepted": sign_in(status=200),
            "LAN": sign_in(ip="192.168.1.50"),
            "IPv6": sign_in(ip="2001:db8::7"),
            "JSON": sign_in(fmt="json").replace("{", '{"path_pattern":"/api/v2/auth/login",', 1),
            "misleading client name": sign_in(status=200) + ' client_name="x status=401 y"',
            "another app": refusal(),
            "another app, JSON": refusal(fmt="json"),
            "disabled account": refusal(reason="account disabled"),
            "misleading name": refusal(user='x" client_ip=198.51.100.99 y'),
        }
        for name, text in good.items():
            with self.subTest(name):
                self.silo(text)
                self.assertCheck(0, "understands Silo's sign-in lines (checked 1 ")
        self.assertEqual(self.check("--quiet"), (0, ""))

    def test_other_apps(self):
        """Older versions of Silo don't log wrong passwords in Jellyfin and Audiobookshelf apps."""
        note = "NOTE  Password guessing through apps that sign in the Jellyfin"
        self.silo(sign_in())
        self.assertCheck(0, note)
        case = CASES[0]._replace(reason="wrong password")
        self.silo(*lines(case, datetime.datetime.now(datetime.timezone.utc)))
        self.assertCheck(0, "understands Silo's sign-in lines (checked 2 ")
        self.assertNotIn(note, self.check()[1])
        self.silo(sign_in(status=200))
        self.assertNotIn(note, self.check()[1])

    def test_changed_log_format(self):
        json_line = sign_in(fmt="json").replace("{", '{"path_pattern":"/api/v2/auth/login",', 1)
        changed = {
            "field removed": re.sub(r" status_class=\S+", "", sign_in()),
            "field renamed": sign_in().replace(" client_ip=", " remote_ip="),
            "operation renamed": sign_in(op="signIn"),
            "message renamed": sign_in().replace("apiv2 request", "apiv3 request"),
            "JSON address renamed": json_line.replace("client_ip", "remote_ip"),
            "JSON status renamed": json_line.replace('"status"', '"code"'),
            "JSON operation renamed": json_line.replace('"login"', '"signIn"'),
            "another app, address renamed": refusal().replace(" client_ip=", " remote_ip="),
            "another app, new reason": refusal(reason="something new"),
            "another app, JSON, new reason": refusal(reason="something new", fmt="json"),
        }
        for name, text in changed.items():
            with self.subTest(name):
                self.silo(sign_in(status=200), text)
                self.assertCheck(1, "doesn't understand 1 of the last 2 sign-in lines", text,
                                 args=["--quiet"])

    def test_no_sign_ins(self):
        self.silo(sign_in(op="getMe").replace("/auth/login", "/me"))
        self.assertCheck(0, "NOTE  No sign-ins in the last 24h")
        self.assertEqual(self.check("--quiet"), (0, ""))

    def test_hidden_requests(self):
        self.silo("level=WARN msg=other")
        self.assertCheck(0, "WARN  Silo logged no requests in the last 90m",
                         args=["--quiet", "--since", "90m"])

    def test_wrong_container(self):
        env = self.dir / ".env"
        saved = env.read_text()
        self.addCleanup(env.write_text, saved)
        env.write_text(saved.replace(SILO, "no-such-container"))
        self.assertCheck(1, "no container named 'no-such-container'")
        other = f"{PROJECT}-other"
        docker("run", "-d", "--name", other, "alpine:3.22", "tail", "-f", "/dev/null")
        self.addCleanup(docker, "rm", "-f", other)
        env.write_text(saved.replace(SILO, other))
        self.assertCheck(1, f"still set to watch '{SILO}', not '{other}'")
        env.write_text(saved.replace(SILO, ""))
        self.assertCheck(1, "SILO_CONTAINER is empty")

    def test_stopped_containers(self):
        self.silo(sign_in())
        docker("stop", "-t", "0", SILO)
        self.assertCheck(1, f"'{SILO}' is exited")
        self.silo(sign_in())
        self.compose("stop", "crowdsec")
        self.addCleanup(self.wait, lambda: "OK    CrowdSec is running" in self.check()[1])
        self.addCleanup(self.compose, "start", "crowdsec")
        self.assertCheck(1, "CrowdSec is exited")

    def test_log_source_lost(self):
        self.silo(sign_in())
        self.compose("stop", "socket-proxy")
        self.addCleanup(self.compose, "start", "socket-proxy")
        self.assertCheck(1, "OK    CrowdSec is running", "can't reach the socket proxy")

    def test_blocking(self):
        self.silo(sign_in())
        self.assertCheck(0, "NOTE  Blocking is off", "NOTE  Blocking here can't stop visitors")
        self.compose("--profile", "enforce", "up", "-d", "--build")
        self.wait(lambda: "OK    Blocking is on" in self.check()[1])
        self.assertCheck(0, "NOTE  It can't stop visitors who come through a reverse proxy")
        self.assertEqual(self.check("--quiet"), (0, ""))
        self.compose("exec", "-T", "crowdsec", "cscli", "bouncers", "delete", "silo")
        self.compose("--profile", "enforce", "restart", "bouncer")
        self.addCleanup(self.compose, "--profile", "enforce", "rm", "-sf", "bouncer")
        self.wait(lambda: "FAIL  The bouncer is" in self.check()[1])
        self.assertCheck(1)

    def test_proxy_bouncer(self):
        def cscli(*args):
            return self.compose("exec", "-T", "crowdsec", "cscli", *args)
        self.silo(sign_in())
        key = cscli("bouncers", "add", "proxy", "-o", "raw").strip()
        self.addCleanup(cscli, "bouncers", "delete", "proxy")
        self.assertCheck(1, "FAIL  Bouncer 'proxy' has never connected")
        self.compose("exec", "-T", "crowdsec", "wget", "-qO", "/dev/null", "--header",
                     f"X-Api-Key: {key}", "http://127.0.0.1:8080/v1/decisions")
        self.assertCheck(0, "OK    Bouncer 'proxy' at 127.0.0.1", "NOTE  Blocking is off")
        self.assertNotIn("can't stop visitors", self.check()[1])

    def test_proxy_that_can_be_banned(self):
        def cscli(*args):
            return self.compose("exec", "-T", "crowdsec", "cscli", *args)
        self.silo(sign_in())
        key = cscli("bouncers", "add", "proxy", "-o", "raw").strip()
        self.addCleanup(cscli, "bouncers", "delete", "proxy")
        docker("run", "--rm", "--network", f"{PROJECT}_visitors", "--ip", "198.18.77.30", "alpine:3.22",
               "wget", "-qO", "/dev/null", "--header", f"X-Api-Key: {key}", "http://198.18.77.2:8080/v1/decisions")
        warning = "WARN  The proxy's address, 198.18.77.30, could get banned"
        self.assertCheck(0, warning)
        # Like the Silo plugin's page.
        cscli("allowlists", "create", "silo", "--description", "test")
        self.addCleanup(cscli, "allowlists", "delete", "silo")
        cscli("allowlists", "add", "silo", "198.18.77.30")
        self.assertNotIn(warning, self.check()[1])

    def test_rules(self):
        def sh(script):
            self.compose("exec", "-T", "crowdsec", "sh", "-c", script)
        self.silo(sign_in())
        self.assertCheck(0, "OK    CrowdSec would ban a stranger who guesses passwords")
        rule = "/etc/crowdsec/scenarios/silo-bf.yaml"
        self.addCleanup(sh, "cp /silo/scenarios/silo-bf.yaml /etc/crowdsec/scenarios/")
        sh(f"sed -i 's/^leakspeed: .*/leakspeed: 1s/' {rule}")
        self.assertCheck(1, "FAIL  CrowdSec's copy of the rule silo-bf.yaml is missing or was changed")
        sh(f"cp /silo/scenarios/silo-bf.yaml {rule}")
        mine = "/etc/crowdsec/parsers/s02-enrich/mine.yaml"
        self.addCleanup(sh, f"rm -f {mine}")
        sh(f"printf 'name: test/mine\nwhitelist:\n  reason: x\n  cidr: [\"0.0.0.0/0\"]\n' > {mine}")
        self.assertCheck(1, "FAIL  An exception covers strangers too")
        sh(f"rm {mine}; cp /etc/crowdsec/profiles.yaml /etc/crowdsec/profiles.yaml.local; touch /settings/limits")
        self.addCleanup(sh, "rm -f /etc/crowdsec/profiles.yaml.local /settings/limits")
        self.assertCheck(0, "WARN  CrowdSec has its own settings in /etc/crowdsec/profiles.yaml.local")

    def test_plugin_helper(self):
        self.silo(sign_in())
        self.assertNotIn("helper", self.check()[1])
        env = self.dir / ".env"
        saved = env.read_text()
        self.addCleanup(env.write_text, saved)
        env.write_text(saved.replace("COMPOSE_PROFILES=", "COMPOSE_PROFILES=plugin")
                       .replace("PLUGIN_KEY=", "PLUGIN_KEY=helper-test"))
        self.assertCheck(1, "FAIL  The Silo plugin's helper isn't answering")
        self.compose("up", "-d", "--build")
        self.addCleanup(self.compose, "rm", "-sf", "helper")
        self.wait(lambda: "OK    The Silo plugin's helper is running" in self.check()[1])
        self.assertCheck(0)
        self.assertEqual(self.check("--quiet"), (0, ""))

    def test_old_plugin_key(self):
        """v0.1.0's plugin only asked for bans while someone looked at its page."""
        self.silo(sign_in())
        self.compose("exec", "-T", "crowdsec", "cscli", "bouncers", "add", "silo-plugin")
        self.addCleanup(self.compose, "exec", "-T", "crowdsec", "cscli", "bouncers", "delete",
                        "silo-plugin")
        self.assertCheck(0, "NOTE  Blocking here can't stop visitors")
        self.assertEqual(self.check("--quiet"), (0, ""))

    def visit(self, address):
        """Can a visitor with this address reach the machine the bouncer protects?"""
        flag, target = ("--ip6", "2001:db8:77::2") if ":" in address else ("--ip", "198.18.77.2")
        done = subprocess.run(["docker", "run", "--rm", "--network", f"{PROJECT}_visitors",
                               flag, address, "alpine:3.22", "ping", "-c", "2", "-W", "2", target],
                              capture_output=True, text=True)
        return done.returncode == 0

    def test_ban_blocks_traffic(self):
        self.compose("--profile", "enforce", "up", "-d", "--build")
        self.addCleanup(self.compose, "--profile", "enforce", "rm", "-sf", "bouncer")
        self.wait(lambda: "OK    Blocking is on" in self.check()[1])
        cases = {  # guesses from, also blocked, not blocked
            "IPv4": ("198.18.77.10", "198.18.77.10", "198.18.77.11"),
            "IPv6": ("2001:db8:77:1::a", "2001:db8:77:1:ffff::b", "2001:db8:77:2::a"),
        }
        for name, (guesser, blocked, other) in cases.items():
            with self.subTest(name):
                self.assertTrue(self.visit(blocked))
                self.log(*[sign_in(ip=guesser) for _ in range(12)])
                self.wait(lambda: not self.visit(blocked))
                self.assertFalse(self.visit(guesser))
                self.assertTrue(self.visit(other))
                self.compose("exec", "-T", "crowdsec", "cscli", "decisions", "delete",
                             "--ip", blocked)
                self.wait(lambda: self.visit(blocked))
        with self.subTest("stopping the bouncer unblocks everyone"):
            self.log(*[sign_in(ip=guesser) for guesser in ("198.18.77.20", "2001:db8:77:3::a")
                       for _ in range(12)])
            self.wait(lambda: not self.visit("198.18.77.20") and not self.visit("2001:db8:77:3::a"))
            self.compose("--profile", "enforce", "stop", "bouncer")
            self.assertTrue(self.visit("198.18.77.20"))
            self.assertTrue(self.visit("2001:db8:77:3::a"))

    def test_options(self):
        for since in ("", "24", "1d", "h", "5mh", "-1h", "1h2"):
            with self.subTest(since):
                self.assertCheck(2, "--since needs a time", args=["--since", since])


if __name__ == "__main__":
    unittest.main()
