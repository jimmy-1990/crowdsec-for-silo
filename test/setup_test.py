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
        for name in ("setup.sh", "update.sh", ".env.example"):
            shutil.copy(ROOT / name, self.dir)
        self.env = self.dir / ".env"
        self.allowlist = self.dir / "crowdsec/parsers/silo-allowlist.yaml"
        self.program("bin/docker", DOCKER)
        self.program("bin/sleep", "#!/bin/sh\n")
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
        self.assertEqual(self.run_setup(answers=["", "3", "x", "2", "", "", "s", "", "n"]), 0,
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
                self.assertEqual(self.run_setup(answers=["", "", "", *answers, "n"]), 0, self.output)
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
        self.run_setup(answers=["", "", "", "y", "n"])
        self.assertIn("came from 203.0.113.7.", self.output)
        self.assertNotIn("198.51.100.1", self.allowlist.read_text())

    def test_no_wrong_password_yet(self):
        self.sign_in(status=200)
        answers = ["", "", "", "", "s", "nonsense", "203.0.113.7 2001:db8:5::/64", "n"]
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
        self.assertEqual(self.run_setup(answers=["", "", "\x04", "\x04", "\x04"]), 0, self.output)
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
        for image, files in (("bouncer", ("docker-compose.yml", "bouncer/docker-compose.yml")),
                             ("helper", ("docker-compose.yml",))):
            tag = subprocess.run([ROOT / ".github/images.sh", "tag", image], check=True,
                                 capture_output=True, text=True).stdout.strip()
            for name in files:
                self.assertIn(f"image: ghcr.io/jimmy-1990/crowdsec-for-silo-{image}:{tag}\n",
                              (ROOT / name).read_text(), f"{name}: run .github/images.sh update")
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
