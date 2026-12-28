#!/usr/bin/env python3
"""Test setup.sh and update.sh in a temporary folder, with a stand-in for the docker command."""
import datetime
import os
import pathlib
import pty
import re
import shutil
import subprocess
import tempfile
import unittest

from lines import CASES, line

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHELL = os.environ.get("SETUP_SHELL", "sh").split()
SILO = "ghcr.io/silo-server/silo-server:latest"
ONE = [f"/media-silo-1 running {SILO}", "/postgres running pgvector/pgvector:pg18"]
TWO = [f"/Silo running {SILO}", f"/old-silo running {SILO}"]
# Enough of docker to get through setup.sh. Commands run inside a container read their input
# like the real ones do, which would swallow answers. install_test.py uses the real thing.
DOCKER = r"""#!/bin/sh
cd "$(dirname "$0")/.."
echo "$*" >> calls
for last; do :; done
case "$*" in
  "compose version") [ ! -e no-compose ] ;;
  "ps -aq") cut -d ' ' -f 1 inspect; exit "$(cat status)" ;;
  "inspect --format"*) cat inspect ;;
  *State.Status*bouncer) echo running ;;
  *State.Status*) awk -v name="/$last" '$1 == name { print $2; found = 1 } END { exit !found }' inspect ;;
  *Config.Image*) echo crowdsec ;;
  network*) printf '2001:db8::1\n172.17.0.1\n' ;;
  logs*) cat log ;;
  *explain*) grep -q 'client_ip=192.168' && echo 'ignored by whitelist' ;;
  compose*"ps -aq bouncer") [ ! -e blocking ] || echo bouncer ;;
  *"enforce up"*) touch blocking ;;
  compose*port*) echo 172.17.0.1:8082 ;;
  *"enforce rm"*) rm -f blocking ;;
  *"cat /settings/blocking") cat switch 2>/dev/null ;;
  *"echo on > /settings/blocking") echo on > switch ;;
  *"echo off > /settings/blocking") echo off > switch ;;
  *exec*) cat > /dev/null
    case "$*" in *"bouncers inspect"*) [ -e key ] ;; esac ;;
esac
"""
CHECK = """#!/bin/sh
echo "OK    CrowdSec is reading Silo's log"
cd "$(dirname "$0")"
[ ! -e blocking ] || [ "$(cat switch)" = off ] || echo "OK    Blocking is on"
"""


class Setup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = pathlib.Path(temp.name, "with space")
        (self.dir / "crowdsec/parsers").mkdir(parents=True)
        for name in ("setup.sh", "update.sh", ".env.example", "docker-compose.yml"):
            shutil.copy(ROOT / name, self.dir)
        self.env = self.dir / ".env"
        self.allowlist = self.dir / "crowdsec/parsers/silo-allowlist.yaml"
        self.program("bin/docker", DOCKER)
        self.program("bin/sleep", "#!/bin/sh\n")
        # This machine is 192.168.1.10, and 100.64.0.1 in a VPN.
        self.program("bin/ip", """#!/bin/sh
case "$*" in
  "-4 route show default") echo "default via 192.168.1.1 dev eth0 proto dhcp" ;;
  "-4 -o addr") ip -4 -o addr show dev eth0; ip -4 -o addr show dev tailscale0 ;;
  "-4 -o addr show dev eth0") printf '2: eth0    inet %s/24 scope global eth0\\n' 192.168.1.10 192.168.1.11 ;;
  "-4 -o addr show dev tailscale0") echo "3: tailscale0    inet 100.64.0.1/32 scope global tailscale0" ;;
  "-4 route get 192.168.1.10") echo "local $4 dev lo src $4 uid 0" ;;
  "-4 route get 192.168."*) echo "$4 dev eth0 src 192.168.1.10 uid 0" ;;
  "-4 route get 100."*) echo "$4 dev tailscale0 table 52 src 100.64.0.1 uid 0" ;;
  *) exit 2 ;;
esac
""")
        self.program("check.sh", CHECK)
        (self.dir / "log").touch()
        self.containers(ONE)

    def program(self, name, text):
        path = self.dir / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def containers(self, lines, status=0):
        """Make `docker ps` and `docker inspect` report these containers."""
        (self.dir / "inspect").write_text("".join(text + "\n" for text in lines))
        (self.dir / "status").write_text(str(status))

    def sign_in(self, **changes):
        """Make Silo's log contain a sign-in, a rejected one unless changed."""
        case = CASES[0]._replace(**changes)
        (self.dir / "log").write_text(line(case, datetime.datetime.now(datetime.timezone.utc)) + "\n")

    def calls(self):
        return (self.dir / "calls").read_text()

    def run_setup(self, *args, answers=None):
        """Run setup.sh. With answers, it gets a terminal and is asked questions."""
        env = {**os.environ, "PATH": f"{self.dir}/bin:{os.environ['PATH']}"}
        master = None
        stdin = subprocess.DEVNULL
        if answers is not None:
            master, stdin = pty.openpty()
            os.write(master, "".join(a + "\n" for a in answers).encode())
        try:
            done = subprocess.run([*SHELL, self.dir / "setup.sh", *args], stdin=stdin, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, timeout=20)
        finally:
            if master is not None:
                os.close(stdin)
                os.close(master)
        self.output = done.stdout
        return done.returncode

    def container(self):
        return re.search(r"^SILO_CONTAINER=(.*)$", self.env.read_text(), re.M).group(1)

    def assertNothingWritten(self):
        self.assertFalse(self.env.exists(), self.output)
        self.assertFalse(self.allowlist.exists(), self.output)

    def setting(self, name):
        return re.search(rf"^{name}=(.*)$", self.env.read_text(), re.M).group(1)

    def start_over(self):
        for name in (".env", "crowdsec/parsers/silo-allowlist.yaml", "blocking", "switch", "key", "calls"):
            (self.dir / name).unlink(missing_ok=True)

    def test_finds_the_only_silo(self):
        self.assertEqual(self.run_setup(), 0, self.output)
        self.assertEqual(self.container(), "media-silo-1")
        self.assertRegex(self.env.read_text(), r"(?m)^BOUNCER_KEY=[0-9a-f]{64}$")
        self.assertEqual(self.setting("DISABLE_ONLINE_API"), "false")
        self.assertEqual(self.setting("LAPI_ADDRESS"), "127.0.0.1")
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        self.assertIn("cidr: []", self.allowlist.read_text())
        self.assertIn("compose up -d\n", self.calls())
        self.assertNotIn("enforce up", self.calls())
        self.assertEqual(self.setting("COMPOSE_PROFILES"), "")

    def test_finds_a_pinned_or_mirrored_image(self):
        for image in ("ghcr.io/silo-server/silo-server@sha256:abc",
                      "registry.example/silo-server/silo-server"):
            self.start_over()
            self.containers([f"/pinned running {image}"])
            self.assertEqual(self.run_setup(), 0, self.output)
            self.assertEqual(self.container(), "pinned")

    def test_no_silo(self):
        for lines in ([], ["/x running example/silo-server-tools:1"]):
            self.containers(lines)
            self.assertEqual(self.run_setup(answers=[]), 1, self.output)
            self.assertIn("No Silo container found", self.output)
            self.assertNothingWritten()

    def test_silo_not_running(self):
        self.containers([f"/Silo exited {SILO}"])
        for args in ((), ("--container", "Silo")):
            self.assertEqual(self.run_setup(*args), 1, self.output)
            self.assertIn("'Silo' is exited, not running", self.output)
            self.assertNothingWritten()
        self.assertEqual(self.run_setup("--container", "other"), 1, self.output)
        self.assertIn("Couldn't find the Silo container 'other'", self.output)
        self.assertNothingWritten()

    def test_another_container_later(self):
        self.containers(TWO)
        self.assertEqual(self.run_setup("--no-input", "--container", "old-silo"), 0, self.output)
        before = (self.dir / ".env").read_text()
        self.assertEqual(self.run_setup("--no-input"), 0, self.output)
        self.assertEqual((self.dir / ".env").read_text(), before)
        self.assertEqual(self.run_setup("--no-input", "--container", "other"), 1, self.output)
        self.assertEqual((self.dir / ".env").read_text(), before)
        self.assertEqual(self.run_setup("--no-input", "--container", "Silo"), 0, self.output)
        self.assertIn("now watches the container 'Silo'", self.output)
        self.assertEqual(self.container(), "Silo")
        self.assertEqual(sorted((self.dir / ".env").read_text().splitlines()),
                         sorted(before.replace("old-silo", "Silo").splitlines()))

    def test_docker_not_available(self):
        self.containers([], status=1)
        self.assertEqual(self.run_setup(), 1, self.output)
        self.assertIn("Is Docker running", self.output)
        self.assertNothingWritten()

    def test_compose_missing(self):
        (self.dir / "no-compose").touch()
        self.assertEqual(self.run_setup(), 1, self.output)
        self.assertIn("needs Docker with the Compose plugin", self.output)
        self.assertNothingWritten()

    def test_asks_which_of_several(self):
        self.containers(TWO)
        self.assertEqual(self.run_setup(answers=["", "3", "x", "2", "", "n", "s", "", "n"]), 0,
                         self.output)
        self.assertEqual(self.container(), "old-silo")

    def test_several_without_input(self):
        self.containers(TWO)
        for kwargs in ({}, {"answers": ["1"]}):
            self.assertEqual(self.run_setup("--no-input", **kwargs), 1, self.output)
            self.assertIn("old-silo (running)", self.output)
            self.assertNothingWritten()

    def test_everything_in_one_go(self):
        self.sign_in(ip="203.0.113.7")
        self.assertEqual(self.run_setup(answers=["n", "y", "y", "", "y", "y"]), 0, self.output)
        self.assertEqual(self.setting("DISABLE_ONLINE_API"), "true")
        self.assertEqual(self.setting("LAPI_ADDRESS"), "127.0.0.1")
        self.assertEqual(self.setting("COMPOSE_PROFILES"), "plugin")
        self.assertEqual(self.setting("PLUGIN_CHANGES"), "yes")
        self.assertIn("The wrong password came from 203.0.113.7.", self.output)
        self.assertIn('    - "203.0.113.7"\n  cidr: []', self.allowlist.read_text())
        self.assertIn("restart crowdsec", self.calls())
        self.assertIn("OK    Blocking is on", self.output)
        self.assertRegex(self.output, r"\n  http://172\.17\.0\.1:8082#helper-[0-9a-f]{64}\n")

    def test_address_from_the_sign_in(self):
        cases = {
            "IPv6": ({"ip": "2001:db8:5::9"}, ["y"], '  cidr:\n    - "2001:db8:5::9/64"\n'),
            "JSON": ({"ip": "203.0.113.7", "fmt": "json"}, ["y"], '    - "203.0.113.7"\n'),
            "someone else": ({"ip": "203.0.113.7"}, ["", "maybe", "n"], None),
            "LAN": ({"ip": "192.168.1.50"}, [], None),
        }
        for name, (changes, answers, expected) in cases.items():
            with self.subTest(name):
                self.start_over()
                self.sign_in(**changes)
                if changes.get("fmt") == "json":
                    log = self.dir / "log"
                    log.write_text(log.read_text().replace(
                        "{", '{"path_pattern":"/api/v2/auth/login",', 1))
                self.assertEqual(self.run_setup(answers=["", "n", "", *answers, "n"]), 0, self.output)
                self.assertIn(f"came from {changes['ip']}.", self.output)
                text = self.allowlist.read_text()
                if expected:
                    self.assertIn(expected, text)
                else:
                    self.assertNotIn(changes["ip"], text)

    def test_misleading_names_in_the_log(self):
        self.sign_in(ip="203.0.113.7")
        log = self.dir / "log"
        log.write_text(log.read_text().replace(
            "client_ip=", 'client_name="x client_ip=198.51.100.1 y" client_ip='))
        self.run_setup(answers=["", "n", "", "y", "n"])
        self.assertIn("came from 203.0.113.7.", self.output)
        self.assertNotIn("198.51.100.1", self.allowlist.read_text())

    def test_no_wrong_password_yet(self):
        self.sign_in(status=200)
        answers = ["", "n", "", "", "s", "nonsense", "203.0.113.7 2001:db8:5::/64", "n"]
        self.assertEqual(self.run_setup(answers=answers), 0, self.output)
        self.assertEqual(self.output.count("shows no wrong password"), 2)
        self.assertIn("Not an IP address or range: nonsense", self.output)
        self.assertIn('  ip:\n    - "192.0.2.1" # example, not a real address\n'
                      '    - "203.0.113.7"\n  cidr:\n    - "2001:db8:5::/64"\n',
                      self.allowlist.read_text())

    def test_without_questions(self):
        self.assertEqual(self.run_setup("--no-input", "--block", "--plugin", "--no-sharing",
                                        "--allow", "2001:db8:5::9"), 0, self.output)
        self.assertIn('  cidr:\n    - "2001:db8:5::9/64"\n', self.allowlist.read_text())
        self.assertEqual(self.setting("DISABLE_ONLINE_API"), "true")
        self.assertIn("OK    Blocking is on", self.output)
        self.assertIn("http://172.17.0.1:8082#helper-", self.output)

    def test_cancelling_writes_nothing(self):
        for answers in (["\x04"], ["", "\x04"], ["", "y", "\x04"]):
            self.assertEqual(self.run_setup(answers=answers), 1, self.output)
            self.assertNothingWritten()

    def test_leaving_later_blocks_nothing(self):
        self.assertEqual(self.run_setup(answers=["", "n", "\x04", "\x04", "\x04"]), 0, self.output)
        self.assertFalse((self.dir / "blocking").exists())

    def test_problems_are_reported(self):
        self.program("check.sh", CHECK + "echo 'FAIL  something'; exit 1\n")
        self.assertEqual(self.run_setup("--plugin"), 1, self.output)
        self.assertIn("FAIL  something", self.output)
        self.assertIn("#helper-", self.output)

    def test_running_it_again(self):
        """Overwrites nothing, and only asks what can still change."""
        self.assertEqual(self.run_setup(), 0, self.output)
        self.allowlist.write_text("mine\n")
        before = self.env.read_text()
        self.sign_in(ip="203.0.113.7")
        self.assertEqual(self.run_setup(answers=["", "y", "y"]), 0, self.output)
        self.assertIn("add it to crowdsec/parsers/silo-allowlist.yaml", self.output)
        self.assertIn("OK    Blocking is on", self.output)
        for address, before_it in (("203.0.113.7", "  ip:"), ("2001:db8:5::9", "  cidr:")):
            self.allowlist.write_text('whitelist:\n  ip:\n    - "192.0.2.1"\n  cidr: []\n')
            self.sign_in(ip=address)
            self.assertEqual(self.run_setup(answers=["", "y"]), 0, self.output)
            entry = address + "/64" if ":" in address else address
            self.assertIn(f'{before_it}\n    - "{entry}"\n', self.allowlist.read_text())
        self.allowlist.write_text("mine\n")
        self.assertEqual(self.run_setup(answers=["s"]), 0, self.output)
        self.assertNotIn("Turn on blocking?", self.output)
        self.assertEqual(self.env.read_text(), before)
        self.assertEqual(self.allowlist.read_text(), "mine\n")

    def test_adds_a_missing_allowlist(self):
        self.env.write_text("SILO_CONTAINER=media-silo-1\n")
        self.assertEqual(self.run_setup("--allow", "203.0.113.7"), 0, self.output)
        self.assertEqual(self.env.read_text(), "SILO_CONTAINER=media-silo-1\n")
        self.assertIn('"203.0.113.7"', self.allowlist.read_text())

    def test_addresses(self):
        good = ["203.0.113.7", "203.0.113.0/24", "2001:db8::1", "::1", "2001:db8::/32",
                "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::"]
        bad = ["", "203.0.113", "203.0.113.256", "203.0.113.07", "203.0.113.7/33",
               "0.0.0.0/0", "::/0", "203.0.113.7/", "1.2.3.4/8/8", "1::2::3", ":::", ":1::2",
               "1:2:3", "1:2:3:4:5:6:7:8:9", "12345::", "g::1", '1.2.3.4" #', "example.com"]
        for address in good + bad:
            with self.subTest(address):
                self.start_over()
                code = self.run_setup("--allow", address)
                self.assertEqual(code, 0 if address in good else 1, self.output)
                self.assertEqual(self.allowlist.exists(), address in good)

    def test_plugin_after_an_earlier_setup(self):
        """Only adds its own settings, also to an .env from v0.1.0 that has none of them."""
        self.assertEqual(self.run_setup("--block"), 0, self.output)
        old = re.sub(r"(?m)^(# For the Silo|# helper listens|COMPOSE_|PLUGIN_|HELPER_).*\n", "",
                     self.env.read_text())
        self.env.write_text(old)
        (self.dir / "key").touch()  # v0.1.0's
        self.assertEqual(self.run_setup("--plugin", answers=[""]), 0, self.output)
        key = self.setting("PLUGIN_KEY")
        self.assertRegex(key, "^helper-[0-9a-f]{64}$")
        self.assertEqual(self.env.read_text(), old + "HELPER_ADDRESS=172.17.0.1\n"
                         f"PLUGIN_KEY={key}\nPLUGIN_CHANGES=no\nCOMPOSE_PROFILES=plugin\n")
        self.assertIn("Paste this connection code", self.output)
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        self.assertIn(f"\n  http://172.17.0.1:8082#{key}\n", self.output)
        self.assertIn("bouncers delete silo-plugin", self.output)
        self.assertNotIn("wrong password", self.output)

        after = self.env.read_text()
        (self.dir / "key").unlink()
        self.assertEqual(self.run_setup("--plugin", answers=[]), 0, self.output)
        self.assertIn("same as before", self.output)
        self.assertNotIn("Allow changes", self.output)
        self.assertIn(f"#{key}\n", self.output)
        self.assertNotIn("bouncers delete", self.output)
        self.assertEqual(self.env.read_text(), after)

    def test_allowing_changes(self):
        """Off until someone says yes, and turning it on keeps the connection code."""
        self.assertEqual(self.run_setup("--plugin"), 0, self.output)
        key = self.setting("PLUGIN_KEY")
        self.assertEqual(self.setting("PLUGIN_CHANGES"), "")
        self.assertIn("only shows things", self.output)
        self.assertEqual(self.run_setup("--plugin", answers=["y"]), 0, self.output)
        self.assertEqual(self.setting("PLUGIN_CHANGES"), "yes")
        self.assertEqual(self.run_setup("--plugin"), 0, self.output)
        self.assertEqual(self.setting("PLUGIN_CHANGES"), "yes")
        self.allowlist.chmod(0o600)
        for changes in ("no", "yes"):
            self.assertEqual(self.run_setup("--changes", changes, answers=[]), 0, self.output)
            self.assertEqual(self.setting("PLUGIN_CHANGES"), changes)
            self.assertIn(f"#{key}\n", self.output)
        self.assertEqual(self.allowlist.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.run_setup("--changes", "maybe"), 1, self.output)
        self.assertIn("needs yes or no", self.output)

    def test_blocking_switch(self):
        """Allowing changes starts the bouncer, but never turns blocking on or off."""
        def switch():
            return (self.dir / "switch").read_text().strip()
        self.assertEqual(self.run_setup("--changes", "yes"), 0, self.output)
        self.assertTrue((self.dir / "blocking").exists())
        self.assertEqual(switch(), "off")
        self.assertNotIn("Blocking is on", self.output)
        self.assertEqual(self.run_setup("--changes", "no"), 0, self.output)
        self.assertFalse((self.dir / "blocking").exists())

        self.assertEqual(self.run_setup("--changes", "yes"), 0, self.output)
        self.sign_in(ip="203.0.113.7")
        self.assertEqual(self.run_setup(answers=["", "y", "n"]), 0, self.output)
        self.assertIn("Turn on blocking?", self.output)
        self.assertEqual(switch(), "off")
        self.assertEqual(self.run_setup("--block"), 0, self.output)
        self.assertEqual(switch(), "on")
        self.assertIn("OK    Blocking is on", self.output)
        for changes in ("yes", "no"):
            self.assertEqual(self.run_setup("--changes", changes), 0, self.output)
            self.assertIn("OK    Blocking is on", self.output)

    def test_removing_the_plugin(self):
        """Blocking stays as it is."""
        self.assertEqual(self.run_setup("--no-plugin"), 1, self.output)
        self.assertNothingWritten()
        for block in ("--block", "--changes"):
            self.start_over()
            self.assertEqual(self.run_setup("--changes", "yes"), 0, self.output)
            if block == "--block":
                self.assertEqual(self.run_setup(block), 0, self.output)
            self.env.write_text(self.env.read_text().replace("COMPOSE_PROFILES=", "COMPOSE_PROFILES=mine,"))
            self.assertEqual(self.run_setup("--no-plugin"), 0, self.output)
            self.assertEqual(self.setting("COMPOSE_PROFILES"), "mine")
            self.assertEqual(self.setting("PLUGIN_KEY"), "")
            self.assertEqual(self.setting("PLUGIN_CHANGES"), "")
            self.assertIn("rm -sf helper", self.calls())
            self.assertEqual("OK    Blocking is on" in self.output, block == "--block")
            self.assertEqual((self.dir / "blocking").exists(), block == "--block")
            self.assertEqual((self.dir / "switch").read_text().strip(), "on")
        self.assertEqual(self.run_setup("--no-plugin", "--plugin"), 1, self.output)

    def proxy_command(self):
        return re.search(r"(?s)\ndocker run -d --name crowdsec-for-silo-proxy .*?-bouncer:\S+\n", self.output).group()

    def test_proxy(self):
        self.assertEqual(self.run_setup("--proxy", "192.168.1.20"), 0, self.output)
        self.assertEqual(self.setting("LAPI_ADDRESS"), "192.168.1.10")
        self.assertIn('"192.168.1.20"', self.allowlist.read_text())
        self.assertIn("bouncers add proxy-192.168.1.20 --key", self.calls())
        self.assertNotIn("enforce up", self.calls())
        command = self.proxy_command()
        self.assertRegex(command, r"-e LAPI_ADDRESS=192\.168\.1\.10 -e LAPI_PORT=8081 -e LISTS_PORT=8083 \\\n"
                                  r"  -e BOUNCER_KEY=[0-9a-f]{64} ")
        self.assertEqual(self.setting("COMPOSE_PROFILES"), "proxy")
        self.assertNotIn(self.setting("BOUNCER_KEY"), self.output)
        self.assertEqual(self.run_setup("--proxy", "192.168.1.20"), 0, self.output)
        self.assertEqual(self.proxy_command(), command)
        self.assertEqual(self.run_setup("--proxy", "100.64.0.9"), 0, self.output)
        self.assertNotEqual(self.proxy_command(), command)
        self.assertIn("-e LAPI_ADDRESS=100.64.0.1 ", self.proxy_command())
        self.assertEqual(self.setting("LAPI_ADDRESS"), "192.168.1.10")
        self.assertEqual(self.setting("PROXY_ADDRESSES"), "100.64.0.1")
        self.assertEqual(self.setting("COMPOSE_PROFILES"), "proxy,relay")
        # The first one still works.
        self.assertEqual(self.run_setup("--proxy", "192.168.1.20"), 0, self.output)
        self.assertEqual(self.proxy_command(), command)
        # This one isn't a LAN address, so it needs the allowlist.
        self.assertIn('  ip:\n    - "100.64.0.9"\n    - "192.0.2.1"', self.allowlist.read_text())

    def test_proxy_after_v0_1_0(self):
        """It set Docker's own address for the plugin, which the proxy can't reach."""
        self.assertEqual(self.run_setup(), 0, self.output)
        old = self.env.read_text().replace("LAPI_ADDRESS=127.0.0.1", "LAPI_ADDRESS=172.17.0.1")
        for old_code in (True, False):
            with self.subTest(old_code=old_code):
                self.env.write_text(old)
                if old_code:
                    (self.dir / "key").touch()
                else:
                    (self.dir / "key").unlink()
                self.assertEqual(self.run_setup("--proxy", "192.168.1.20"), 0, self.output)
                self.assertEqual(self.setting("LAPI_ADDRESS"), "192.168.1.10")
                self.assertIn("-e LAPI_ADDRESS=192.168.1.10 ", self.proxy_command())
                self.assertEqual("connection code from v0.1.0" in self.output, old_code)
                self.assertEqual(self.run_setup("--proxy", "192.168.1.20"), 0, self.output)
                self.assertNotIn("connection code from v0.1.0", self.output)

    def test_proxy_in_a_vpn(self):
        """Docker can't start CrowdSec while an address is missing, so this never becomes LAPI_ADDRESS."""
        for again in (False, True):
            self.assertEqual(self.run_setup("--proxy", "100.64.0.9"), 0, self.output)
            self.assertEqual(self.setting("LAPI_ADDRESS"), "127.0.0.1")
            self.assertEqual(self.setting("PROXY_ADDRESSES"), "100.64.0.1")
            self.assertEqual(self.setting("COMPOSE_PROFILES"), "relay,proxy")
            self.assertIn("-e LAPI_ADDRESS=100.64.0.1 ", self.proxy_command())
        self.assertEqual(self.run_setup("--proxy", "192.168.1.20"), 0, self.output)
        self.assertEqual(self.setting("LAPI_ADDRESS"), "192.168.1.10")
        self.assertEqual(self.setting("PROXY_ADDRESSES"), "100.64.0.1")

    def test_proxy_after_a_new_address(self):
        """Docker can't start CrowdSec with an address that this machine doesn't have any more."""
        self.assertEqual(self.run_setup(), 0, self.output)
        env = self.env.read_text().replace("LAPI_ADDRESS=127.0.0.1", "LAPI_ADDRESS=192.168.1.99")
        for proxy, address, more in (("192.168.1.20", "192.168.1.10", ""), ("100.64.0.9", "127.0.0.1", "100.64.0.1")):
            with self.subTest(proxy=proxy):
                self.env.write_text(env)
                self.assertEqual(self.run_setup("--proxy", proxy), 0, self.output)
                self.assertIn("doesn't have the address 192.168.1.99 any more", self.output)
                self.assertEqual(self.setting("LAPI_ADDRESS"), address)
                self.assertEqual(self.setting("PROXY_ADDRESSES"), more)
                self.assertIn(f"-e LAPI_ADDRESS={more or address} ", self.proxy_command())

    def test_proxy_keeps_the_address(self):
        """From before the relay, or one that someone chose."""
        self.assertEqual(self.run_setup(), 0, self.output)
        env = re.sub("(?m)^PROXY_ADDRESSES=.*\n", "", self.env.read_text())
        for address, proxy, more in (("100.64.0.1", "100.64.0.9", ""), ("192.168.1.11", "192.168.1.20", ""),
                                     ("100.64.0.1", "192.168.1.20", "192.168.1.10"),
                                     ("192.168.1.10", "10.9.9.9", "")):  # no route
            with self.subTest(address=address, proxy=proxy):
                self.env.write_text(env.replace("LAPI_ADDRESS=127.0.0.1", f"LAPI_ADDRESS={address}"))
                self.assertEqual(self.run_setup("--proxy", proxy), 0, self.output)
                self.assertEqual(self.setting("LAPI_ADDRESS"), address)
                self.assertEqual(self.env.read_text().count("PROXY_ADDRESSES="), 1 if more else 0)
                self.assertIn(f"-e LAPI_ADDRESS={more or address} ", self.proxy_command())
                self.assertEqual("relay" in self.setting("COMPOSE_PROFILES"), bool(more))

    def test_proxy_with_questions(self):
        self.program("check.sh", CHECK + """echo "OK    Bouncer 'proxy-192.168.1.20' at 192.168.1.20"\n""")
        self.sign_in(ip="203.0.113.7")
        self.assertEqual(self.run_setup("--proxy", "192.168.1.20", answers=["", "n", "", "", "y"]), 0, self.output)
        self.assertIn("The proxy is connected", self.output)
        self.assertNotIn("Turn on blocking?", self.output)
        self.assertIn('    - "192.168.1.20"\n    - "203.0.113.7"\n', self.allowlist.read_text())
        self.sign_in(ip="192.168.1.20")
        self.assertEqual(self.run_setup("--proxy", "192.168.1.20", answers=["", ""]), 0, self.output)
        self.assertIn("add the proxy to the trusted proxies", self.output)

    def test_bad_proxy_addresses(self):
        for address in ("", "203.0.113.7", "192.168.1.0/24", "fd00::1", "10.0.0.256", "proxy", "100.128.0.1",
                        "192.168.1.10", "10.9.9.9"):  # the last two: this machine itself, and no route
            with self.subTest(address):
                self.assertEqual(self.run_setup("--proxy", address), 1, self.output)
                self.assertNothingWritten()

    def test_plugin_keeps_other_settings(self):
        self.assertEqual(self.run_setup(), 0, self.output)
        self.env.write_text(self.env.read_text()
                            .replace("HELPER_ADDRESS=127.0.0.1", "HELPER_ADDRESS=192.168.1.10")
                            .replace("COMPOSE_PROFILES=", "COMPOSE_PROFILES=mine"))
        self.assertEqual(self.run_setup("--plugin"), 0, self.output)
        self.assertEqual(self.setting("HELPER_ADDRESS"), "192.168.1.10")
        self.assertEqual(self.setting("COMPOSE_PROFILES"), "mine,plugin")

    def test_bad_container_names(self):
        for name in ("", "a b", "a/b", "$(id)", "-x"):
            with self.subTest(name):
                self.assertEqual(self.run_setup("--container", name), 1, self.output)
                self.assertNothingWritten()

    def test_images(self):
        """Changed files need a new tag, or people would keep running the old image."""
        for image in ("bouncer", "helper"):
            tag = subprocess.run([ROOT / ".github/images.sh", "tag", image], check=True,
                                 capture_output=True, text=True).stdout.strip()
            self.assertIn(f"image: ghcr.io/jimmy-1990/crowdsec-for-silo-{image}:{tag}\n",
                          (ROOT / "docker-compose.yml").read_text(), "run .github/images.sh update")
        # A different cscli could change the database in a way that CrowdSec doesn't know.
        crowdsec = re.search(r"^ARG CROWDSEC=(.+)$", (ROOT / "helper/Dockerfile").read_text(), re.M)[1]
        self.assertIn(f"image: {crowdsec}\n", (ROOT / "docker-compose.yml").read_text(),
                      "run .github/images.sh update")

    def update(self, *args):
        env = {**os.environ, "PATH": f"{self.dir}/bin:{os.environ['PATH']}"}
        done = subprocess.run([*SHELL, self.dir / "update.sh", *args], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        self.output = done.stdout
        return done.returncode

    def test_update(self):
        """install_test.py applies one for real."""
        self.assertEqual(self.update(), 1, self.output)
        self.assertIn("Run ./setup.sh first", self.output)
        self.assertEqual(self.run_setup(), 0, self.output)
        self.assertEqual(self.update(), 1, self.output)
        self.assertIn("didn't come from 'git clone'", self.output)

        def git(*args, folder=self.dir):
            subprocess.run(["git", "-C", folder, "-c", "user.name=x", "-c", "user.email=x", *args],
                           check=True, capture_output=True)
        source = self.dir.parent / "source"
        source.mkdir()
        shutil.copy(self.dir / "update.sh", source)
        git("init", "-b", "main", folder=source)
        git("add", ".", folder=source)
        git("commit", "-m", "old", folder=source)
        git("init", "-b", "main")
        git("remote", "add", "origin", source)
        (self.dir / "update.sh").unlink()
        git("pull", "origin", "main")
        git("branch", "--set-upstream-to", "origin/main")
        with (source / "update.sh").open("a") as script:
            script.write("echo new version\n")
        git("commit", "-am", "new", folder=source)
        (self.dir / "calls").unlink()
        self.assertEqual(self.update(), 0, self.output)
        self.assertIn("new version", self.output)
        self.assertIn("compose restart crowdsec", self.calls())
        self.assertNotIn("enforce up", self.calls())
        (self.dir / "blocking").touch()
        self.assertEqual(self.update("--no-pull"), 0, self.output)
        self.assertIn("--profile enforce up -d\n", self.calls())


if __name__ == "__main__":
    unittest.main()
