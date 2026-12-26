#!/usr/bin/env python3
"""Synthetic Silo log lines, and which rule each address should trip.

Run directly to print the quick cases, stamped with the current time.
test/run.py replays every case. Addresses are from documentation and private ranges.
"""
import datetime
import ipaddress
import json
from typing import NamedTuple, Optional


class Case(NamedTuple):
    name: str
    ip: str
    count: int
    expect: Optional[str] = None  # rule that must ban this address, None = no ban
    gap: int = 0                  # seconds between lines
    status: int = 401
    op: str = "login"
    rid: str = "0123456789abcdef"
    fmt: str = "text"
    step: int = 0                 # how far apart the addresses are, 0 = always the same

    def address(self, i):
        return str(ipaddress.ip_address(self.ip) + i * self.step)

    def sources(self):
        """What would be banned: IPv4 by address, IPv6 by /64."""
        found = set()
        for i in range(self.count):
            address = self.address(i)
            if ":" in address:
                address = str(ipaddress.ip_network((address, 64), strict=False))
            found.add(address)
        return found


CASES = [
    Case("fast guessing", "203.0.113.10", 12, "silo-bf"),
    Case("fast guessing, JSON log", "203.0.113.60", 12, "silo-bf", fmt="json"),
    Case("fast guessing, rate limited", "203.0.113.61", 12, "silo-bf", status=429),
    Case("under the fast limit", "203.0.113.20", 9),
    Case("successful sign-ins", "203.0.113.30", 30, status=200),
    Case("expired tokens", "203.0.113.40", 30, op="getMe"),
    Case("LAN address", "192.168.1.50", 30),
    Case("allowlisted address", "203.0.113.200", 30),
    Case("allowlisted range", "198.18.0.7", 30),
    Case("allowlisted IPv6 range", "2001:db8:1::7", 30),
    Case("allowlisted IPv6 address, from its /64", "2001:db8:5::1", 30, step=1),
    Case("private IPv6 address", "fd12:3456:789a::7", 30),
    Case("link-local IPv6 address", "fe80::7", 30),
    Case("fast guessing, IPv6", "2001:db8:2::7", 12, "silo-bf-ipv6"),
    Case("fast guessing, spread over a /64", "2001:db8:3::1", 12, "silo-bf-ipv6", step=2**60 // 16),
    Case("same count, spread over many /64s", "2001:db8:4::1", 12, step=2**64),
    Case("slow guessing, spread over a /64", "2001:db8:6::1", 40, "silo-slow-bf-ipv6",
         gap=120, step=1),
    Case("injected address", "203.0.113.50", 30, status=200,
         rid='"x client_ip=198.51.100.99 status=401"'),
    Case("slow guessing", "203.0.113.70", 40, "silo-slow-bf", gap=120),
    Case("under the slow limit", "203.0.113.90", 20, gap=120),
    Case("slower than the slow rule", "203.0.113.80", 40, gap=660),
]

# test/run.py passes these to setup.sh, which writes the allowlist.
ALLOW = ["203.0.113.200", "198.18.0.0/24", "2001:db8:1::/64", "2001:db8:5::9"]


def line(case, when, i=0):
    ts = when.isoformat(timespec="milliseconds")
    if case.fmt == "json":
        return json.dumps({"time": ts, "level": "INFO", "msg": "apiv2 request",
                           "request_id": case.rid, "operation_id": case.op, "status": case.status,
                           "client_ip": case.address(i)}, separators=(",", ":"))
    return (f'time={ts} level=INFO msg="apiv2 request" component=apiv2 request_id={case.rid} '
            f'api_major=2 operation_id={case.op} method=POST path_pattern=/api/v2/auth/login '
            f'status={case.status} status_class={case.status//100}xx error_code=invalid_token '
            f'auth_class=public duration_ms=100 body_bytes=202 client_ip={case.address(i)}')


def replay_log(cases=CASES):
    """All lines in time order, backdated so that the last ones are from just now.

    Timestamps are UTC on purpose: when CrowdSec replays a file whose timestamps
    have a negative offset, it can treat the new bans as already expired.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    rows = [(now - datetime.timedelta(seconds=c.gap * (c.count - 1 - i)), c, i)
            for c in cases for i in range(c.count)]
    rows.sort(key=lambda row: row[0])
    return "".join(line(c, when, i) + "\n" for when, c, i in rows)


if __name__ == "__main__":
    print(replay_log([c for c in CASES if c.gap == 0]), end="", flush=True)
