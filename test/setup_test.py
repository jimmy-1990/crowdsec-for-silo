#!/usr/bin/env python3
"""Test setup.sh in a temporary folder, with a stand-in for the docker command."""
import os
import pathlib
import pty
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHELL = os.environ.get("SETUP_SHELL", "sh").split()
SILO = "ghcr.io/silo-server/silo-server:latest"
ONE = [f"/media-silo-1 running {SILO}", "/postgres running pgvector/pgvector:pg18"]
TWO = [f"/Silo running {SILO}", f"/old-silo exited {SILO}"]


class Setup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = pathlib.Path(temp.name, "with space")
        (self.dir / "crowdsec/parsers").mkdir(parents=True)
        for name in ("setup.sh", ".env.example"):
            shutil.copy(ROOT / name, self.dir)
        self.env = self.dir / ".env"
        self.allowlist = self.dir / "crowdsec/parsers/silo-allowlist.yaml"
        self.containers(ONE)

    def containers(self, lines, status=0):
        """Make `docker ps` and `docker inspect` report these containers."""
        (self.dir / "bin").mkdir(exist_ok=True)
        (self.dir / "inspect").write_text("".join(line + "\n" for line in lines))
        fake = self.dir / "bin/docker"
        ids = " ".join(f"id{i}" for i in range(len(lines)))
        fake.write_text(f"""#!/bin/sh
case "$1" in
  ps) for id in {ids}; do echo "$id"; done; exit {status} ;;
  inspect) cat "{self.dir}/inspect" ;;
esac
""")
        fake.chmod(0o755)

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

    def test_finds_the_only_silo(self):
        self.assertEqual(self.run_setup(), 0, self.output)
        self.assertEqual(self.container(), "media-silo-1")
        self.assertRegex(self.env.read_text(), r"(?m)^BOUNCER_KEY=[0-9a-f]{64}$")
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        self.assertIn("cidr: []", self.allowlist.read_text())

    def test_finds_a_pinned_or_mirrored_image(self):
        for image in ("ghcr.io/silo-server/silo-server@sha256:abc",
                      "registry.example/silo-server/silo-server"):
            self.env.unlink(missing_ok=True)
            self.containers([f"/pinned running {image}"])
            self.assertEqual(self.run_setup(), 0, self.output)
            self.assertEqual(self.container(), "pinned")

    def test_no_silo(self):
        for lines in ([], ["/x running example/silo-server-tools:1"]):
            self.containers(lines)
            self.assertEqual(self.run_setup(answers=[]), 1, self.output)
            self.assertIn("No Silo container found", self.output)
            self.assertNothingWritten()

    def test_docker_not_available(self):
        self.containers([], status=1)
        self.assertEqual(self.run_setup(), 1, self.output)
        self.assertIn("Is Docker running", self.output)
        self.assertNothingWritten()

    def test_asks_which_of_several(self):
        self.containers(TWO)
        self.assertEqual(self.run_setup(answers=["", "3", "x", "2", "", ""]), 0, self.output)
        self.assertEqual(self.container(), "old-silo")

    def test_several_without_input(self):
        self.containers(TWO)
        for kwargs in ({}, {"answers": ["1"]}):
            self.assertEqual(self.run_setup("--no-input", **kwargs), 1, self.output)
            self.assertIn("old-silo (exited)", self.output)
            self.assertNothingWritten()

    def test_named_container_skips_docker(self):
        self.containers([], status=1)
        self.assertEqual(self.run_setup("--container", "Silo"), 0, self.output)
        self.assertEqual(self.container(), "Silo")

    def test_asks_for_addresses_until_valid(self):
        answers = ["nonsense", "203.0.113.7 2001:db8:5::/64", "n"]
        self.assertEqual(self.run_setup(answers=answers), 0, self.output)
        self.assertIn("Not an IP address or range: nonsense", self.output)
        text = self.allowlist.read_text()
        self.assertIn('  ip:\n    - "192.0.2.1" # example, not a real address\n'
                      '    - "203.0.113.7"\n  cidr:\n    - "2001:db8:5::/64"\n', text)

    def test_widens_an_ipv6_address(self):
        self.assertEqual(self.run_setup("--allow", "2001:db8:5::9"), 0, self.output)
        self.assertIn('  cidr:\n    - "2001:db8:5::9/64"\n', self.allowlist.read_text())

    def test_cancelling_writes_nothing(self):
        for answers in (["\x04"], ["", "\x04"]):
            self.assertEqual(self.run_setup(answers=answers), 1, self.output)
            self.assertNothingWritten()

    def test_never_overwrites(self):
        self.env.write_text("mine\n")
        self.allowlist.write_text("mine\n")
        self.assertEqual(self.run_setup("--container", "x", "--allow", "203.0.113.7"), 0)
        self.assertEqual(self.env.read_text(), "mine\n")
        self.assertEqual(self.allowlist.read_text(), "mine\n")

    def test_adds_a_missing_allowlist(self):
        self.env.write_text("mine\n")
        self.containers([], status=1)
        self.assertEqual(self.run_setup("--allow", "203.0.113.7"), 0, self.output)
        self.assertEqual(self.env.read_text(), "mine\n")
        self.assertIn('"203.0.113.7"', self.allowlist.read_text())

    def test_addresses(self):
        good = ["203.0.113.7", "203.0.113.0/24", "2001:db8::1", "::1", "2001:db8::/32",
                "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::"]
        bad = ["", "203.0.113", "203.0.113.256", "203.0.113.07", "203.0.113.7/33",
               "0.0.0.0/0", "::/0", "203.0.113.7/", "1.2.3.4/8/8", "1::2::3", ":::", ":1::2",
               "1:2:3", "1:2:3:4:5:6:7:8:9", "12345::", "g::1", '1.2.3.4" #', "example.com"]
        for address in good + bad:
            with self.subTest(address):
                self.allowlist.unlink(missing_ok=True)
                self.env.unlink(missing_ok=True)
                code = self.run_setup("--allow", address)
                self.assertEqual(code, 0 if address in good else 1, self.output)
                self.assertEqual(self.allowlist.exists(), address in good)

    def fake_plugin_docker(self):
        """Enough for the plugin's part to reach `docker compose`, which fails."""
        (self.dir / "bin/docker").write_text(f"""#!/bin/sh
case "$1" in
  ps) echo id0 ;;
  inspect) case "$*" in *Running*) echo true ;; *) cat "{self.dir}/inspect" ;; esac ;;
  network) printf '2001:db8::1\\n172.17.0.1\\n' ;;
  compose) exit 1 ;;
esac
""")

    def test_plugin_in_one_go(self):
        """The rest runs in install_test.py, with real containers."""
        self.fake_plugin_docker()
        for args, answers in (((), ["", "y"]), (("--plugin",), None), (("--plugin",), [""])):
            with self.subTest(args=args, answers=answers):
                self.env.unlink(missing_ok=True)
                self.allowlist.unlink(missing_ok=True)
                self.run_setup(*args, answers=answers)
                self.assertIn("LAPI_ADDRESS=172.17.0.1\n", self.env.read_text())
                self.assertTrue(self.allowlist.exists())
                self.assertNotIn("Switch to", self.output)
                self.assertNotIn("Next:", self.output)

    def test_plugin_after_an_earlier_setup(self):
        """Changes only the address, and only after asking."""
        self.assertEqual(self.run_setup(), 0, self.output)
        before = self.env.read_text()
        self.assertIn("LAPI_ADDRESS=127.0.0.1\n", before)
        self.fake_plugin_docker()
        for answer in ("n", "\x04"):
            self.assertEqual(self.run_setup("--plugin", answers=[answer]), 1, self.output)
            self.assertIn("Cancelled, nothing changed", self.output)
            self.assertEqual(self.env.read_text(), before)
        self.run_setup("--plugin", answers=[""])
        self.assertEqual(sorted(self.env.read_text().splitlines()),
                         sorted(before.replace("=127.0.0.1", "=172.17.0.1").splitlines()))
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        after = self.env.read_text()
        self.run_setup("--plugin", answers=[])
        self.assertNotIn("Switch to", self.output)
        self.assertEqual(self.env.read_text(), after)

    def test_bad_container_names(self):
        for name in ("", "a b", "a/b", "$(id)", "-x"):
            with self.subTest(name):
                self.assertEqual(self.run_setup("--container", name), 1, self.output)
                self.assertNothingWritten()


if __name__ == "__main__":
    unittest.main()
