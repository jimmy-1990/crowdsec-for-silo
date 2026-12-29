#!/usr/bin/env python3
"""Follow the instructions on fresh Docker hosts, then guess passwords from outside.

One host runs Silo, the other a reverse proxy. Both are containers, so blocking uses a
real firewall and real published ports without touching the firewall of this machine.
Needs Docker and internet access, and runs those containers with --privileged.
"""
import datetime
import json
import os
import pty
import re
import select
import subprocess
import time
import unittest

from lines import CASES, line
from run import ROOT, docker

NAME = f"silo-install-{os.getpid()}"
PROXY = f"{NAME}-proxy"
NATIVE = f"{NAME}-native"  # a proxy without Docker
ROUTER = f"{NAME}-router"
# Visitors come through a router, like real ones. On the host's own network, a ban would
# also drop their IPv6 neighbour lookups and hide a missing firewall rule.
VISITORS = f"{NAME}-visitors"
# Between the proxy and Silo. Private addresses like those of some VPNs, which CrowdSec
# doesn't leave alone by itself.
LINK = f"{NAME}-link"
LINK_SILO, LINK_PROXY = "100.127.80.2", "100.127.80.4"
# Another one, for the proxy without Docker.
OTHER = f"{NAME}-other"
OTHER_SILO, OTHER_NATIVE = "100.127.81.2", "100.127.81.5"
NETWORKS = {
    NAME: ("198.18.78.0/24", "2001:db8:78::/64"),
    VISITORS: ("198.18.79.0/24", "2001:db8:79::/48"),
    LINK: ("100.127.80.0/24", "2001:db8:80::/64"),
    OTHER: ("100.127.81.0/24", "2001:db8:81::/64"),
}
# Where visitors connect: host, port
PUBLISHED = (NAME, 8090)  # forward path through the firewall
DIRECT = (NAME, 8092)  # input path
PROXIED = (PROXY, 80)
WITHOUT_DOCKER = (NATIVE, 80)
ADDRESSES = {NAME: ("198.18.78.2", "2001:db8:78::2"), PROXY: ("198.18.78.4", "2001:db8:78::4"),
             NATIVE: ("198.18.78.5", "2001:db8:78::5")}

# Like Silo's own compose file, with IPv6 turned on the way docs/details.md says.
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
NGINX = f"""name: web
services:
  nginx:
    image: nginx:alpine
    ports: ["80:80"]
    configs: [{{source: site, target: /etc/nginx/conf.d/default.conf}}]
configs:
  site:
    content: |
      server {{
        listen 80;
        listen [::]:80;
        location / {{
          proxy_pass http://{LINK_SILO}:8090;
          proxy_set_header X-Forwarded-For $$remote_addr;
        }}
      }}
"""
DEBIAN = """FROM debian:12
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -qy --no-install-recommends \\
  systemd iproute2 nginx-light nftables curl crowdsec-firewall-bouncer
CMD ["/lib/systemd/systemd"]
"""


def sign_in_line(**changes):
    return line(CASES[0]._replace(**changes), datetime.datetime.now(datetime.timezone.utc))


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(subprocess.run, ["docker", "network", "rm", *NETWORKS],
                            capture_output=True)
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-fv", NAME, PROXY, NATIVE, ROUTER],
                            capture_output=True)
        for name, (ipv4, ipv6) in NETWORKS.items():
            docker("network", "create", "--ipv6", "--subnet", ipv4, "--subnet", ipv6, name)
        docker("create", "--name", ROUTER, "--network", NAME, "--init",
               "--ip", "198.18.78.3", "--ip6", "2001:db8:78::3",
               "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1",
               "alpine:3.22", "sleep", "infinity")
        docker("network", "connect", "--ip", "198.18.79.3", "--ip6", "2001:db8:79::3",
               VISITORS, ROUTER)
        docker("start", ROUTER)
        cls.boot(NAME, LINK_SILO)
        cls.boot(PROXY, LINK_PROXY)
        docker("network", "connect", "--ip", OTHER_SILO, OTHER, NAME)

        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                               check=True, capture_output=True, text=True).stdout
        cls.copy(NAME, files)
        cls.host("docker pull -q python:3-alpine &&"
                 "docker tag python:3-alpine ghcr.io/silo-server/silo-server:stand-in &&"
                 "docker run -d --network host -v /app/test:/test:ro python:3-alpine"
                 f" python /test/stand_in.py {DIRECT[1]}")
        cls.silo(SILO + IPV6)
        # From here on, the instructions in README.md and docs/proxy.md.
        cls.setup_output = cls.setup([
            ("Take part?", "n"),
            ("Use the plugin?", "n"),
            ("Press Enter", lambda _: cls.guess("198.18.79.9", times=1) or ""),
            ("Is that your own address?", "y"),
            ("Turn on blocking?", "n"),
        ])

    @classmethod
    def boot(cls, name, link):
        """Start a Docker host."""
        ipv4, ipv6 = ADDRESSES[name]
        docker("create", "--privileged", "--name", name, "--network", NAME,
               "--ip", ipv4, "--ip6", ipv6, "-w", "/app",
               "-e", "DOCKER_TLS_CERTDIR=", "docker:29-dind")
        docker("network", "connect", "--ip", link, LINK, name)
        docker("start", name)
        cls.wait(lambda: subprocess.run(["docker", "exec", name, "docker", "info"],
                                        capture_output=True).returncode == 0)
        cls.host("ip route add 198.18.79.0/24 via 198.18.78.3 &&"
                 "ip -6 route add 2001:db8:79::/48 via 2001:db8:78::3", name)

    @classmethod
    def copy(cls, name, files):
        """Copy these files, one per line, to /app on a host."""
        packed = subprocess.run(["tar", "c", "-T", "-"], cwd=ROOT, check=True,
                                input=files.encode(), capture_output=True).stdout
        subprocess.run(["docker", "exec", "-i", name, "tar", "x", "-C", "/app"],
                       input=packed, check=True)

    @classmethod
    def host(cls, command, name=NAME, **options):
        return docker("exec", "-i", name, "sh", "-c", command, **options)

    @classmethod
    def setup(cls, answers, *args):
        """Run setup.sh in a terminal and answer its questions, in this order."""
        master, terminal = pty.openpty()
        done = subprocess.Popen(["docker", "exec", "-it", NAME, "./setup.sh", *args],
                                stdin=terminal, stdout=terminal, stderr=terminal)
        os.close(terminal)
        output = asked = ""
        while True:
            if not select.select([master], [], [], 300)[0]:
                done.kill()
                raise RuntimeError(f"setup.sh is waiting, next answers {answers}:\n{output}")
            try:
                new = os.read(master, 4096).decode(errors="replace")
            except OSError:  # it's done
                break
            output += new
            asked += new
            if answers and answers[0][0] in asked and asked.endswith((": ", "] ")):
                answer = answers.pop(0)[1]
                os.write(master, ((answer if isinstance(answer, str) else answer(output)) + "\n").encode())
                asked = ""
        os.close(master)
        if done.wait() or answers:
            raise RuntimeError(f"setup.sh failed, or never asked {answers}:\n{output}")
        return output

    @classmethod
    def check(cls):
        return cls.host("./check.sh; true")

    @classmethod
    def silo(cls, compose):
        cls.host("mkdir -p /silo; cd /silo; [ ! -e docker-compose.yml ] || docker compose down")
        cls.host("cat > /silo/docker-compose.yml", input=compose)
        cls.host("cd /silo && docker compose up -d")

    @classmethod
    def wait(cls, ready, seconds=120):
        for _ in range(seconds // 2):
            if ready():
                return
            time.sleep(2)
        raise RuntimeError(f"timed out, last check:\n{cls.check()}")

    @classmethod
    def visitor(cls, address, target, command):
        name, port = target
        ipv4, ipv6 = ADDRESSES[name]
        flag, host = ("--ip6", f"[{ipv6}]") if ":" in address else ("--ip", ipv4)
        route = "ip route add 198.18.78.0/24 via 198.18.79.3;" \
                "ip -6 route add 2001:db8:78::/64 via 2001:db8:79::3;"
        return subprocess.run(["docker", "run", "--rm", "--cap-add", "NET_ADMIN",
                               "--network", VISITORS, flag, address,
                               "-e", f"URL=http://{host}:{port}", "alpine:3.22",
                               "sh", "-c", route + command], capture_output=True, text=True)

    def docker_image_for(self, name):
        """Until main has published the bouncer's image, make one from the files here."""
        image = self.host("sed -n 's/^ *image: \\(.*-bouncer:.*\\)/\\1/p' docker-compose.yml").strip()
        self.copy(name, "bouncer\n")
        self.host(f"docker pull -q {image} || docker build -t {image} bouncer", name)

    def reaches(self, address, target=PUBLISHED):
        return self.visitor(address, target, "wget -q -T 3 -O /dev/null $URL/").returncode == 0

    @classmethod
    def guess(cls, address, target=PUBLISHED, times=12):
        cls.visitor(address, target, f"for i in $(seq {times}); do wget -q -T 3 -O /dev/null"
                                      " --post-data x $URL/api/v2/auth/login; done")

    def unban(self, address):
        self.host(f"docker compose exec -T crowdsec cscli decisions delete --ip {address}")

    def assertBlocksGuessing(self, cases, *targets):
        """Each case: guesses from, also blocked, not blocked. Guesses at the first target."""
        for guesser, blocked, other in cases:
            with self.subTest(guesser):
                for target in targets:
                    self.assertTrue(self.reaches(blocked, target), target)
                self.guess(guesser, targets[0])
                self.wait(lambda: not self.reaches(blocked, targets[0]))
                for target in targets:
                    self.assertFalse(self.reaches(guesser, target), target)
                    self.assertFalse(self.reaches(blocked, target), target)
                    self.assertTrue(self.reaches(other, target), target)

    def plugin_status(self, output):
        """What Silo's container gets from the helper with the code that setup.sh printed."""
        url, key = re.search(r"^  (http://\S+)#(\S+?)\r?$", output, re.M).groups()
        return json.loads(self.host(f"docker exec silo-stack-silo-1 wget -q -O - --header"
                                    f" 'Authorization: Bearer {key}' '{url}/v1/status'"))

    def turned(self, output):
        """Whom the firewalls blocked, by what and where, as the plugin's page shows it."""
        return {(t["address"], t["by"], t.get("where", "")) for t in self.plugin_status(output)["turned"] if t["packets"] > 0}

    def plugin_change(self, output, **change):
        """Asks the helper for a change, as the plugin does. Returns whether it was made."""
        return self.plugin_refusal(output, **change) == ""

    def plugin_refusal(self, output, path="change", **change):
        """Asks the helper for a change, and returns why it wasn't made, or nothing."""
        url, key = re.search(r"^  (http://\S+)#(\S+?)\r?$", output, re.M).groups()
        return self.host("docker exec -i silo-stack-silo-1 python -", input=f"""
import urllib.error, urllib.request
try:
    urllib.request.urlopen(urllib.request.Request({url + "/v1/" + path!r}, {json.dumps(change).encode()!r},
                                                  {{"Authorization": "Bearer {key}"}}), timeout=30)
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
""").strip()

    def add_blocklist(self, output, link):
        """The list comes from the internet, so a download can fail for reasons of its own."""
        for _ in range(5):
            why = self.plugin_refusal(output, action="list", url=link)
            if not re.search("HTTP status|can't be reached|took too long", why):
                break
            print(f"trying again in 15 seconds: {why}", flush=True)
            time.sleep(15)
        self.assertEqual(why, "")

    def plugin_find(self, output, request):
        """Asks the helper who sent this request to Silo, as the plugin does."""
        url, key = re.search(r"^  (http://\S+)#(\S+?)\r?$", output, re.M).groups()
        return self.host(
            f"docker exec silo-stack-silo-1 wget -q -O - --header 'Authorization: Bearer {key}'"
            f" --post-data '{json.dumps({'request': request})}' '{url}/v1/find' || echo refused").strip()

    def test_blocks_guessing(self):
        self.assertIn("The wrong password came from 198.18.79.9.", self.setup_output)
        self.assertIn("OK    CrowdSec understands Silo's sign-in lines", self.setup_output)
        self.assertIn("NOTE  Blocking is off", self.setup_output)
        self.addCleanup(self.host, "docker compose --profile enforce rm -sf bouncer")
        self.assertIn("OK    Blocking is on", self.host("./setup.sh --block"))
        self.assertBlocksGuessing([
            ("198.18.79.10", "198.18.79.10", "198.18.79.11"),
            ("2001:db8:79:1::a", "2001:db8:79:1:ffff::b", "2001:db8:79:2::a"),
        ], PUBLISHED, DIRECT)
        with self.subTest("the address from the setup is never banned"):
            self.guess("198.18.79.9")
            time.sleep(15)  # the bouncer asks for bans every 10 seconds
            self.assertTrue(self.reaches("198.18.79.9"))
        with self.subTest("an update keeps blocking on"):
            self.assertIn("OK    Blocking is on", self.host("./update.sh --no-pull"))
            self.assertFalse(self.reaches("198.18.79.10"))
        with self.subTest("unban"):
            self.unban("198.18.79.10")
            self.wait(lambda: self.reaches("198.18.79.10"))
            self.assertFalse(self.reaches("2001:db8:79:1::a"))
        with self.subTest("stop blocking"):
            self.host("docker compose --profile enforce stop bouncer")
            self.assertTrue(self.reaches("2001:db8:79:1::a"))
        with self.subTest("an update keeps blocking off"):
            self.assertIn("NOTE  Blocking is off", self.host("./update.sh --no-pull"))

    def test_gets_ready_for_the_plugin(self):
        self.host("docker compose --profile enforce up -d --build")
        self.addCleanup(self.host, "docker compose --profile enforce rm -sf bouncer")
        self.wait(lambda: "OK    Blocking is on" in self.check())
        output = self.host("./setup.sh --plugin")
        self.assertIn("OK    The Silo plugin's helper is running", output)
        self.assertEqual([(b["name"], b["connected"]) for b in self.plugin_status(output)["bouncers"]],
                         [("silo", True)])
        with self.subTest("problems in the setup"):
            def problems():
                status = self.plugin_status(output)
                return [p["code"] for p in status["problems"]] if status["checked"] else None
            # The stand-in is like an older Silo, which doesn't log these.
            self.wait(lambda: problems() == ["other-apps"])
            self.host("docker compose stop socket-proxy")
            self.wait(lambda: problems() == ["no-docker"])
            self.host("docker compose up -d")  # what the page says
            self.wait(lambda: problems() == ["other-apps"])
        with self.subTest("other machines can't reach CrowdSec or the helper"):
            self.assertFalse(self.reaches("198.18.79.30", (NAME, 8081)))
            self.assertFalse(self.reaches("198.18.79.30", (NAME, 8082)))
        with self.subTest("blocking still works, and the plugin gets to know"):
            self.assertBlocksGuessing([("198.18.79.30", "198.18.79.30", "198.18.79.31")], PUBLISHED)
            status = self.plugin_status(output)
            self.assertIn("198.18.79.30", [b["address"] for b in status["bans"]])
            self.assertIn("198.18.79.30", [a["address"] for a in status["alerts"]])
            self.assertGreaterEqual(status["reading"]["lines"], 12)
            self.assertEqual(status["reading"]["unread"], 0)
        with self.subTest("it survives stopping and starting everything, and an update"):
            self.host("docker compose stop && docker compose start")
            self.wait(lambda: "OK    The Silo plugin's helper is running" in self.check())
            self.host("docker compose stop crowdsec && docker compose start crowdsec")
            self.assertIn("OK    The Silo plugin's helper is running", self.host("./update.sh --no-pull"))
            self.plugin_status(output)
        with self.subTest("running it again prints the same code"):
            code = re.search(r"http://\S+#\S+", output).group()
            self.assertIn(code, self.host("./setup.sh --plugin"))
        with self.subTest("changes only work once they're turned on"):
            ban = {"action": "ban", "address": "198.18.79.32", "seconds": 3600}
            self.assertFalse(self.plugin_change(output, **ban))
            self.assertIn(code, self.host("./setup.sh --changes yes"))
            self.assertIn("198.18.79.9", [a["address"] for a in self.plugin_status(output)["never"]])
            self.assertTrue(self.reaches("198.18.79.32"))
            self.assertTrue(self.plugin_change(output, **ban))
            self.wait(lambda: not self.reaches("198.18.79.32"))
            self.assertTrue(self.plugin_change(output, action="unban", address="198.18.79.32"))
            self.wait(lambda: self.reaches("198.18.79.32"))
        with self.subTest("open ports"):
            self.wait(lambda: self.plugin_status(output)["ports"])
            ports = {(p["port"], p["protocol"]): p for p in self.plugin_status(output)["ports"]}
            silo, direct, helper = ports[8090, "tcp"], ports[8092, "tcp"], ports[8082, "tcp"]
            self.assertEqual((silo["by"], silo["container"], silo["reach"], silo["addresses"]),
                             ("silo-stack-silo-1", True, "others", None))
            self.assertEqual((direct["container"], direct["reach"]), (True, "others"))  # in the host's network
            self.assertEqual((helper["by"], helper["reach"]), ("crowdsec-for-silo-helper-1", "containers"))
        with self.subTest("the never-ban list works right away, and lifts a ban"):
            self.assertTrue(self.plugin_change(output, action="allow", address="198.18.79.33"))
            self.guess("198.18.79.33")
            self.assertTrue(self.plugin_change(output, action="allow", address="198.18.79.30"))
            self.wait(lambda: self.reaches("198.18.79.30"))
            time.sleep(15)  # the bouncer asks for bans every 10 seconds
            self.assertTrue(self.reaches("198.18.79.33"))
        with self.subTest("finds the address of whoever has the page open"):
            asked = [("text", "198.18.79.37", "0123456789abcdef01234567"),
                     ("json", "2001:db8:79:7::a", "0123456789abcdef01234568"),
                     ("text", "198.18.79.33", "0123456789abcdef01234569")]
            log = "".join(sign_in_line(ip=ip, rid=rid, fmt=fmt, op="none", status=200) + "\n" for fmt, ip, rid in asked)
            self.host("docker exec -i silo-stack-silo-1 sh -c 'cat > /proc/1/fd/1'", input=log)
            found = [json.loads(self.plugin_find(output, rid)) for _, _, rid in asked]
            self.assertEqual([(v["address"], v["listed"]) for v in found],
                             [("198.18.79.37", ""), ("2001:db8:79:7::/64", ""), ("198.18.79.33", "198.18.79.33")])
            self.assertEqual(self.plugin_find(output, "0123456789abcdef0123456a"), "refused")
        with self.subTest("blocklists"):
            link = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/8.txt"  # a short one
            self.add_blocklist(output, link)
            self.wait(lambda: self.plugin_status(output)["lists_blocked"])
            self.assertGreater(self.plugin_status(output)["lists"][0]["entries"], 0)
            # As if two visitors were on that list, too. The never-ban list wins.
            more = "198.18.79.33\n198.18.79.38-198.18.79.39\n2001:db8:79:8::-2001:db8:79:8:ffff:ffff:ffff:ffff\n"
            self.assertEqual(self.plugin_refusal(output, path="upload", name="own.txt", text=more), "")
            self.assertTrue(self.plugin_change(output, action="allow", address="198.18.79.38"))
            for target in PUBLISHED, DIRECT:
                self.wait(lambda: not self.reaches("198.18.79.39", target))
                self.assertFalse(self.reaches("2001:db8:79:8::a", target))
                self.assertTrue(self.reaches("198.18.79.38", target))
                self.assertTrue(self.reaches("198.18.79.33", target))
                self.assertTrue(self.reaches("198.18.79.40", target))
            blocked = {("198.18.79.39", "list", ""), ("2001:db8:79:8::/64", "list", "")}
            self.wait(lambda: blocked <= self.turned(output), 180)
            self.assertFalse({"198.18.79.33", "198.18.79.38", "198.18.79.40"} & {t[0] for t in self.turned(output)})
            self.assertIn("OK    Blocking is on", self.host("./update.sh --no-pull"))
            self.assertLessEqual(blocked, self.turned(output))
            self.wait(lambda: not self.reaches("198.18.79.39"))
            self.assertTrue(self.plugin_change(output, action="unblock"))
            self.wait(lambda: self.reaches("198.18.79.39"))
            self.assertNotIn("silo", self.host("docker compose --profile enforce exec -T bouncer nft list tables"))
            self.assertTrue(self.plugin_change(output, action="block"))
            self.wait(lambda: not self.reaches("198.18.79.39"))
            self.assertTrue(self.plugin_change(output, action="unlist", url=link))
            self.assertTrue(self.plugin_change(output, action="unlist", url="file:own.txt"))
            self.wait(lambda: self.reaches("198.18.79.39"))
            self.assertTrue(self.reaches("2001:db8:79:8::a"))
            self.add_blocklist(output, link)  # for removing the plugin
        with self.subTest("other limits"):
            self.assertEqual(self.plugin_status(output)["limits"], {"attempts": 10, "seconds": 14400, "slow": 20, "longer": False})
            self.assertTrue(self.plugin_change(output, action="limits", attempts=4, seconds=86400))
            time.sleep(5)  # CrowdSec follows Silo's log again a moment after it reloads
            self.guess("198.18.79.34", times=3)
            self.guess("198.18.79.35", times=4)
            self.wait(lambda: not self.reaches("198.18.79.35"))
            self.assertTrue(self.reaches("198.18.79.34"))
            bans = {b["address"]: b["seconds"] for b in self.plugin_status(output)["bans"]}
            self.assertGreater(bans["198.18.79.35"], 80000)
            self.wait(lambda: ("198.18.79.35", "ban", "") in self.turned(output), 180)
        with self.subTest("longer bans for whoever comes back"):
            limits = {"action": "limits", "attempts": 4}
            self.assertTrue(self.plugin_change(output, **limits, seconds=14400, longer=True))
            time.sleep(5)
            address = "198.18.79.36"
            for lasts, unban_here in ((14400, True), (14400, False), (86400, False), (604800, False)):
                self.guess(address, times=4)
                self.wait(lambda: not self.reaches(address))
                bans = {b["address"]: b["seconds"] for b in self.plugin_status(output)["bans"]}
                self.assertAlmostEqual(bans[address], lasts, delta=300)
                if unban_here:  # then it doesn't count
                    self.assertTrue(self.plugin_change(output, action="unban", address=address))
                else:  # as if it was over
                    self.unban(address)
                self.wait(lambda: self.reaches(address))
                self.host("docker compose restart crowdsec")  # forgets the attempts, not the bans
                self.wait(lambda: "OK    CrowdSec is running" in self.check())
                time.sleep(10)
            self.assertTrue(self.plugin_change(output, **limits, seconds=86400, longer=False))
        with self.subTest("turning blocking off and on in the plugin"):
            self.assertTrue(self.plugin_change(output, action="unblock"))
            self.assertTrue(self.reaches("198.18.79.35"))
            self.assertNotIn("crowdsec", self.host("docker compose --profile enforce exec -T bouncer nft list tables"))
            self.assertIn("NOTE  Blocking is off", self.host("./update.sh --no-pull"))
            status = self.plugin_status(output)
            self.assertEqual((status["blocking"], status["bouncers"][0]["connected"]), ("off", False))
            self.assertEqual(status["limits"], {"attempts": 4, "seconds": 86400, "slow": 20, "longer": False})
            self.assertTrue(self.plugin_change(output, action="block"))
            self.wait(lambda: not self.reaches("198.18.79.35"))
            self.assertIn("OK    Blocking is on", self.check())
        with self.subTest("a bouncer that crashes starts again, and one that's stopped can't be switched"):
            self.host("docker compose --profile enforce exec -T bouncer pkill -9 -f crowdsec-firewall")
            self.wait(lambda: self.plugin_status(output)["blocking"] == "on")
            self.wait(lambda: not self.reaches("198.18.79.35"))
            self.host("docker compose --profile enforce stop bouncer")
            self.assertTrue(self.reaches("198.18.79.35"))
            status = self.plugin_status(output)
            self.assertEqual((status["blocking"], status["bouncers"][0]["connected"]), ("", False))
            self.assertFalse(self.plugin_change(output, action="block"))
        with self.subTest("removing the plugin"):
            self.host("./setup.sh --changes yes && ./setup.sh --no-plugin; true")
            self.assertNotIn("helper", self.check())
            left = self.host("docker compose exec -T crowdsec ls /settings")
            self.assertNotIn("list", left)
            self.assertNotIn("blocked-", left)
            self.assertEqual(self.host("docker compose --profile plugin ps -aq helper"), "")
        with self.subTest("removing it, then all in one go on a new install"):
            image = self.host("sed -n 's/^ *image: \\(.*-bouncer:.*\\)/\\1/p' docker-compose.yml").strip()
            tables = lambda: self.host(f"docker run --rm --network host --cap-add NET_ADMIN --entrypoint nft {image} list tables")
            self.assertIn("ip ", tables())  # Docker's own
            self.host("docker compose --profile '*' down -v")
            self.assertNotRegex(tables(), "crowdsec|silo")
            self.assertEqual(self.host("docker ps -aq --filter label=com.docker.compose.project=crowdsec-for-silo"), "")
            self.host("rm .env crowdsec/parsers/silo-allowlist.yaml")
            output = self.host("./setup.sh --no-input --no-sharing --changes yes")
            self.assertIn("NOTE  Blocking is off", output)
            status = self.plugin_status(output)
            self.assertEqual((status["bans"], status["blocking"]), ([], "off"))
            self.assertTrue(self.plugin_change(output, action="block"))
            self.assertIn("OK    Blocking is on", self.check())
        with self.subTest("sign-ins that CrowdSec doesn't understand"):
            self.addCleanup(self.silo, SILO + IPV6)  # check.sh fails while these are in the log
            changed = sign_in_line().replace(" client_ip=", " remote_ip=")
            renamed = sign_in_line(op="signIn")
            self.host("docker exec -i silo-stack-silo-1 sh -c 'cat > /proc/1/fd/1'",
                      input=f"{changed}\n{renamed}\n")
            self.wait(lambda: self.plugin_status(output)["reading"]["unread"] == 2)

    def test_notices_hidden_ipv6_visitors(self):
        self.assertNotIn("IPv6", self.check())
        self.addCleanup(self.silo, SILO + IPV6)
        self.silo(SILO)
        self.wait(lambda: self.reaches("2001:db8:79:5::a"))
        self.assertIn("NOTE  Silo's Docker network has no IPv6", self.check())
        self.guess("2001:db8:79:5::a")
        self.assertIn("WARN  Some sign-ins", self.check())

    def test_proxy_blocks_guessing(self):
        self.host("mkdir -p /web && cat > /web/docker-compose.yml", PROXY, input=NGINX + IPV6)
        self.host("cd /web && docker compose up -d", PROXY)
        self.wait(lambda: self.reaches("198.18.79.21", PROXIED))

        # docs/proxy.md
        def on_proxy(output):
            self.host(re.search(r"(?s)\ndocker rm -f .*?-bouncer:\S+", output).group().replace("\r", ""), PROXY)
            return ""
        # Until someone runs the command there, it says that the proxy isn't connected.
        output = self.host(f"./setup.sh --no-input --proxy {LINK_PROXY}; true")
        self.assertIn(f"FAIL  Bouncer 'proxy-{LINK_PROXY}' has never connected", output)
        self.docker_image_for(PROXY)
        output = self.setup([
            ("Press Enter", on_proxy),
            ("Press Enter", lambda _: self.guess("198.18.79.8", PROXIED, times=1) or ""),
            ("Is that your own address?", "y"),
        ], "--proxy", LINK_PROXY)
        self.assertIn("The proxy is connected", output)
        self.assertIn("The wrong password came from 198.18.79.8.", output)
        self.assertIn(f"OK    Bouncer 'proxy-{LINK_PROXY}' at {LINK_PROXY}", output)
        self.assertNotIn("could get banned", output)
        self.assertNotIn("API is open", output)
        self.assertNotIn("FAIL", output)
        allowlist = self.host("cat crowdsec/parsers/silo-allowlist.yaml")
        for address in (LINK_PROXY, "198.18.79.8"):
            self.assertEqual(allowlist.count(f'"{address}"'), 1)

        self.assertBlocksGuessing([
            ("198.18.79.20", "198.18.79.20", "198.18.79.21"),
            ("2001:db8:79:20::a", "2001:db8:79:20:ffff::b", "2001:db8:79:21::a"),
        ], PROXIED)
        with self.subTest("the proxy does the blocking"):
            self.assertTrue(self.reaches("198.18.79.20", PUBLISHED))
        with self.subTest("unban"):
            self.unban("198.18.79.20")
            self.wait(lambda: self.reaches("198.18.79.20", PROXIED))
        with self.subTest("a network that comes up late, such as a VPN"):
            self.assertEqual(self.host("grep ^LAPI_ADDRESS= .env").strip(), "LAPI_ADDRESS=127.0.0.1")
            device = self.host(f"ip -4 -o addr | grep -F ' {LINK_SILO}/' | awk '{{ print $2 }}'").strip()
            self.host(f"docker compose stop && ip addr del {LINK_SILO}/24 dev {device} && docker compose start")
            self.wait(lambda: "OK    CrowdSec is running" in self.check())
            self.assertIn(f"WARN  This machine doesn't have the address {LINK_SILO}", self.check())
            self.host(f"ip addr add {LINK_SILO}/24 dev {device}")
            self.wait(lambda: self.reaches("198.18.79.23", PROXIED))
            self.guess("198.18.79.23", PROXIED)
            self.wait(lambda: not self.reaches("198.18.79.23", PROXIED))
            self.assertNotIn("doesn't have the address", self.check())
        with self.subTest("the Silo machine can block too"):
            self.host("docker compose --profile enforce up -d --build")
            self.addCleanup(self.host, "docker compose --profile enforce rm -sf bouncer")
            self.wait(lambda: "OK    Blocking is on" in self.check())
        with self.subTest("running it again keeps the proxy connected"):
            self.host(f"./setup.sh --no-input --proxy {LINK_PROXY}; true")
            self.wait(lambda: f"OK    Bouncer 'proxy-{LINK_PROXY}'" in self.check())
        with self.subTest("the plugin's blocklists"):
            output = self.host("./setup.sh --no-input --changes yes; true")
            at_proxy = lambda: {b["name"]: b["lists"] for b in self.plugin_status(output)["bouncers"]}
            more = "198.18.79.21\n2001:db8:79:21::-2001:db8:79:21:ffff:ffff:ffff:ffff\n"
            self.assertEqual(self.plugin_refusal(output, path="upload", name="own.txt", text=more), "")
            self.wait(lambda: at_proxy() == {"silo": "", f"proxy-{LINK_PROXY}": "new"}, 240)
            self.assertFalse(self.reaches("198.18.79.21", PROXIED))
            self.assertFalse(self.reaches("2001:db8:79:21::a", PROXIED))
            self.assertTrue(self.reaches("198.18.79.22", PROXIED))
            name = f"proxy-{LINK_PROXY}"
            blocked = {("198.18.79.21", "list", name), ("2001:db8:79:21::/64", "list", name), ("198.18.79.23", "ban", name)}
            self.wait(lambda: blocked <= self.turned(output), 180)
            self.assertTrue([b["tells"] for b in self.plugin_status(output)["bouncers"] if b["name"] == name][0])
            self.assertTrue(self.plugin_change(output, action="allow", address="198.18.79.21"))
            self.wait(lambda: self.reaches("198.18.79.21", PROXIED), 240)
            self.assertFalse(self.reaches("2001:db8:79:21::a", PROXIED))
        with self.subTest("other machines can't get them or reach the helper"):
            self.assertFalse(self.reaches("198.18.79.21", (NAME, 8082)))
            self.assertFalse(self.reaches("198.18.79.21", (NAME, 8083)))
        with self.subTest("removing the plugin ends them there too"):
            self.host("./setup.sh --no-plugin; true")
            self.wait(lambda: self.reaches("2001:db8:79:21::a", PROXIED), 240)
        with self.subTest("stop blocking there"):
            self.host("docker stop crowdsec-for-silo-proxy && docker rm crowdsec-for-silo-proxy", PROXY)
            self.host(f"docker compose exec -T crowdsec cscli bouncers delete proxy-{LINK_PROXY}")
            self.host("docker compose restart crowdsec")
            self.wait(lambda: "OK    Blocking is on" in self.check())
            self.assertNotIn("Bouncer 'proxy", self.check())

    def test_proxy_without_docker(self):
        image = docker("build", "-q", "-", input=DEBIAN).strip()
        ipv4, ipv6 = ADDRESSES[NATIVE]
        docker("create", "--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--name", NATIVE,
               "--network", NAME, "--ip", ipv4, "--ip6", ipv6, image)
        docker("network", "connect", "--ip", OTHER_NATIVE, OTHER, NATIVE)
        docker("start", NATIVE)
        native = lambda command, **options: self.host(command, NATIVE, **options)
        self.wait(lambda: "active" == native("systemctl is-active nginx || true").strip())
        native("ip route add 198.18.79.0/24 via 198.18.78.3 && ip -6 route add 2001:db8:79::/48 via 2001:db8:78::3")
        site = re.search(r"(?s)      server .*", NGINX).group().replace("$$", "$").replace(LINK_SILO, OTHER_SILO)
        native("cat > /etc/nginx/sites-enabled/default && systemctl reload nginx", input=site)
        self.wait(lambda: self.reaches("198.18.79.41", WITHOUT_DOCKER))

        # docs/proxy.md, with the files from here
        guide = (ROOT / "docs/proxy.md").read_text().split("## Without Docker on the proxy")[1]
        files = re.search(r"for file in (.*?); do", guide, re.S).group(1).replace("\\", "").split()
        native("systemctl disable --now crowdsec-firewall-bouncer")
        native("mkdir -p /opt/silo-blocklists")
        for file in files:
            native(f"cat > /opt/silo-blocklists/{file.split('/')[-1]}", input=(ROOT / file).read_text())
        native(re.search(r"sudo (chmod \+x .*)", guide).group(1).replace("+x ", "+x /opt/silo-blocklists/").replace(
            ".sh ", ".sh /opt/silo-blocklists/"))
        # The first proxy's address stays when there's one on another network.
        self.host("docker compose --profile relay rm -sf relay")
        self.host(f"sed -i 's/^LAPI_ADDRESS=.*/LAPI_ADDRESS={LINK_SILO}/' .env")
        output = self.host(f"./setup.sh --no-input --proxy {OTHER_NATIVE}; true")
        self.assertEqual(self.host("grep ^LAPI_ADDRESS= .env").strip(), f"LAPI_ADDRESS={LINK_SILO}")
        self.assertIn(f"-e LAPI_ADDRESS={OTHER_SILO} ", output)
        self.addCleanup(self.host, f"docker compose exec -T crowdsec cscli bouncers delete proxy-{OTHER_NATIVE}")
        values = re.findall(r"-e (\w+=\S+)", output)
        self.assertEqual([v.split("=")[0] for v in values], re.findall(r"(?m)^   (\w+)=", guide))
        native("umask 077; cat > /etc/silo-blocklists.env", input="\n".join(values) + "\n")
        # Like those of a CrowdSec that the proxy already has.
        native("nft add table ip crowdsec && nft add table ip6 crowdsec6")
        tables = native("nft list tables")
        for command in re.findall(r"sudo (systemctl enable .*)", guide):
            native(command)

        self.wait(lambda: f"OK    Bouncer 'proxy-{OTHER_NATIVE}' at {OTHER_NATIVE}" in self.check())
        self.assertBlocksGuessing([
            ("198.18.79.40", "198.18.79.40", "198.18.79.41"),
            ("2001:db8:79:40::a", "2001:db8:79:40:ffff::b", "2001:db8:79:41::a"),
        ], WITHOUT_DOCKER)
        with self.subTest("the first network still works"):
            for port in (8081, 8083):
                answer = self.host(f"wget -S -T 5 -O /dev/null http://{LINK_SILO}:{port}/ 2>&1 | grep HTTP/ || true", PROXY)
                self.assertIn(" 404 ", answer)
        with self.subTest("nothing else is open"):
            for port in (8081, 8083):
                self.assertFalse(self.reaches("198.18.79.41", (NAME, port)))
                self.assertEqual(self.host(f"wget -S -T 5 -O /dev/null http://198.18.78.2:{port}/ 2>&1 | grep HTTP/ || true", PROXY), "")
        with self.subTest("the key can't be seen"):
            key = values[-1].split("=")[1]
            self.assertNotIn(key, native("cat /proc/[0-9]*/cmdline | tr '\\0' ' '"))
            self.assertEqual(native("stat -c %a /run/silo-bans /run/silo-bans/config.yaml").split(), ["700", "600"])
        with self.subTest("unban"):
            self.unban("198.18.79.40")
            self.wait(lambda: self.reaches("198.18.79.40", WITHOUT_DOCKER))
        with self.subTest("choosing whether it blocks the lists"):
            output = self.host("./setup.sh --no-input --changes yes; true")
            name = f"proxy-{OTHER_NATIVE}"
            lists = lambda: {b["name"]: b["lists"] for b in self.plugin_status(output)["bouncers"]}[name]
            self.assertEqual(self.plugin_refusal(output, path="upload", name="own.txt", text="198.18.79.42\n"), "")
            self.wait(lambda: lists() == "new", 240)
            self.assertFalse(self.reaches("198.18.79.42", WITHOUT_DOCKER))
            blocked = {("198.18.79.42", "list", name), ("198.18.79.40", "ban", name), ("2001:db8:79:40::/64", "ban", name)}
            self.wait(lambda: blocked <= self.turned(output), 180)
            self.assertTrue(self.plugin_change(output, action="unlistproxy", name=name))
            self.wait(lambda: lists() == "off", 240)
            self.assertTrue(self.reaches("198.18.79.42", WITHOUT_DOCKER))
            self.assertFalse(self.reaches("2001:db8:79:40::a", WITHOUT_DOCKER))  # still banned
            self.assertTrue(self.plugin_change(output, action="listproxy", name=name))
            self.wait(lambda: lists() == "new", 240)
            self.assertFalse(self.reaches("198.18.79.42", WITHOUT_DOCKER))
        with self.subTest("after a crash"):
            native("pkill -9 -f crowdsec-firewall-bouncer || kill -9 $(systemctl show -p MainPID --value silo-bans)")
            self.wait(lambda: native("systemctl is-active silo-bans || true").strip() == "active")
            self.wait(lambda: not self.reaches("2001:db8:79:40::a", WITHOUT_DOCKER))
        with self.subTest("stopping it leaves nothing behind"):
            native(re.search(r"sudo (systemctl disable --now silo-bans[^`]*)", guide).group(1))
            self.assertEqual(native("nft list tables"), tables)
            self.assertTrue(self.reaches("2001:db8:79:40::a", WITHOUT_DOCKER))
            self.assertTrue(self.reaches("198.18.79.42", WITHOUT_DOCKER))
        self.host("./setup.sh --no-plugin; true")


if __name__ == "__main__":
    unittest.main()
