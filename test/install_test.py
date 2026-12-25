#!/usr/bin/env python3
"""Follow the README on a fresh Docker host, then guess passwords from outside.

The host is itself a container, so blocking uses a real firewall and real published
ports without touching the firewall of this machine. Needs Docker and internet access,
and runs that container with --privileged.
"""
import os
import subprocess
import time
import unittest

from run import ROOT, docker

NAME = f"silo-install-{os.getpid()}"
HOST4, HOST6 = "198.18.78.2", "2001:db8:78::2"
# Visitors come through a router, like real ones. On the host's own network, a ban would
# also drop their IPv6 neighbour lookups and hide a missing firewall rule.
VISITORS = f"{NAME}-visitors"
PUBLISHED, DIRECT = 8090, 8092  # forward path and input path through the firewall

# Like Silo's own compose file, with IPv6 turned on the way the README says.
SILO = """name: silo-stack
services:
  silo:
    image: ghcr.io/silo-server/silo-server:stand-in
    command: python /test/stand_in.py 8080
    ports: ["8090:8080"]
    volumes: ["/app/test:/test:ro"]
    stop_grace_period: 0s
"""
IPV6 = """networks:
  default:
    enable_ipv6: true
"""


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(subprocess.run, ["docker", "network", "rm", NAME, VISITORS],
                            capture_output=True)
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-fv", NAME, f"{NAME}-router"],
                            capture_output=True)
        docker("network", "create", "--ipv6", "--subnet", "198.18.78.0/24",
               "--subnet", "2001:db8:78::/64", NAME)
        docker("network", "create", "--ipv6", "--subnet", "198.18.79.0/24",
               "--subnet", "2001:db8:79::/48", VISITORS)
        docker("create", "--name", f"{NAME}-router", "--network", NAME, "--init",
               "--ip", "198.18.78.3", "--ip6", "2001:db8:78::3",
               "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1",
               "alpine:3.22", "sleep", "infinity")
        docker("network", "connect", "--ip", "198.18.79.3", "--ip6", "2001:db8:79::3",
               VISITORS, f"{NAME}-router")
        docker("start", f"{NAME}-router")
        docker("run", "-d", "--privileged", "--name", NAME, "--network", NAME,
               "--ip", HOST4, "--ip6", HOST6, "-w", "/app",
               "-e", "DOCKER_TLS_CERTDIR=", "docker:29-dind")
        cls.wait(lambda: cls.works("docker info"))
        cls.host("ip route add 198.18.79.0/24 via 198.18.78.3 &&"
                 "ip -6 route add 2001:db8:79::/48 via 2001:db8:78::3")
        cls.host("mkdir /silo")
        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                               check=True, capture_output=True, text=True).stdout
        packed = subprocess.run(["tar", "c", "-T", "-"], cwd=ROOT, check=True,
                                input=files.encode(), capture_output=True).stdout
        subprocess.run(["docker", "exec", "-i", NAME, "tar", "x", "-C", "/app"],
                       input=packed, check=True)
        cls.host("docker pull -q python:3-alpine &&"
                 "docker tag python:3-alpine ghcr.io/silo-server/silo-server:stand-in &&"
                 "docker run -d --network host -v /app/test:/test:ro python:3-alpine"
                 f" python /test/stand_in.py {DIRECT}")
        cls.silo(SILO + IPV6)
        # From here on, the README.
        cls.host("sed -i s/ONLINE_API=false/ONLINE_API=true/ .env.example")
        cls.host("./setup.sh --no-input")
        cls.host("docker compose up -d")
        cls.wait(lambda: "OK    CrowdSec is running" in cls.check())

    @classmethod
    def host(cls, command):
        return docker("exec", "-w", "/app", NAME, "sh", "-c", command)

    @classmethod
    def works(cls, command):
        return subprocess.run(["docker", "exec", "-w", "/app", NAME, "sh", "-c", command],
                              capture_output=True).returncode == 0

    @classmethod
    def check(cls):
        return cls.host("./check.sh; true")

    @classmethod
    def silo(cls, compose):
        cls.host("cd /silo; [ ! -e docker-compose.yml ] || docker compose down")
        docker("exec", "-i", NAME, "sh", "-c", "cat > /silo/docker-compose.yml", input=compose)
        cls.host("cd /silo && docker compose up -d")

    @classmethod
    def wait(cls, ready):
        for _ in range(60):
            if ready():
                return
            time.sleep(2)
        raise RuntimeError(f"timed out, last check:\n{cls.check()}")

    def visitor(self, address, command):
        flag, host = ("--ip6", f"[{HOST6}]") if ":" in address else ("--ip", HOST4)
        route = (f"ip route add {HOST4} via 198.18.79.3;"
                 f"ip -6 route add {HOST6} via 2001:db8:79::3;")
        return subprocess.run(["docker", "run", "--rm", "--cap-add", "NET_ADMIN",
                               "--network", VISITORS, flag, address,
                               "-e", f"HOST={host}", "alpine:3.22", "sh", "-c", route + command],
                              capture_output=True, text=True)

    def reaches(self, address, port=PUBLISHED):
        return self.visitor(address, f"wget -q -T 3 -O /dev/null http://$HOST:{port}/").returncode == 0

    def guess(self, address):
        self.visitor(address, "for i in $(seq 12); do wget -q -T 3 -O /dev/null --post-data x"
                              f" http://$HOST:{PUBLISHED}/api/v2/auth/login; done")

    def test_blocks_guessing(self):
        self.host("docker compose --profile enforce up -d --build")
        self.addCleanup(self.host, "docker compose --profile enforce rm -sf bouncer")
        self.wait(lambda: "OK    Blocking is on" in self.check())
        cases = {  # guesses from, also blocked, not blocked
            "IPv4": ("198.18.79.10", "198.18.79.10", "198.18.79.11"),
            "IPv6": ("2001:db8:79:1::a", "2001:db8:79:1:ffff::b", "2001:db8:79:2::a"),
        }
        for name, (guesser, blocked, other) in cases.items():
            with self.subTest(name):
                for port in (PUBLISHED, DIRECT):
                    self.assertTrue(self.reaches(blocked, port))
                self.guess(guesser)
                self.wait(lambda: not self.reaches(blocked))
                for port in (PUBLISHED, DIRECT):
                    self.assertFalse(self.reaches(guesser, port), port)
                    self.assertFalse(self.reaches(blocked, port), port)
                    self.assertTrue(self.reaches(other, port), port)
        with self.subTest("unban"):
            self.host("docker compose exec -T crowdsec cscli decisions delete --ip 198.18.79.10")
            self.wait(lambda: self.reaches("198.18.79.10"))
            self.assertFalse(self.reaches("2001:db8:79:1::a"))
        with self.subTest("stop blocking"):
            self.host("docker compose --profile enforce stop bouncer")
            self.assertTrue(self.reaches("2001:db8:79:1::a"))

    def test_notices_hidden_ipv6_visitors(self):
        self.assertNotIn("IPv6", self.check())
        self.addCleanup(self.silo, SILO + IPV6)
        self.silo(SILO)
        self.wait(lambda: self.reaches("2001:db8:79:5::a"))
        self.assertIn("NOTE  Silo's Docker network has no IPv6", self.check())
        self.guess("2001:db8:79:5::a")
        self.assertIn("WARN  Some sign-ins", self.check())


if __name__ == "__main__":
    unittest.main()
