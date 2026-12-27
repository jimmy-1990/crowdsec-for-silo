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
    reason: Optional[str] = None  # why Silo refused the password, None = an older Silo
    request: bool = True          # with a reason: is there also a request line, or is it another app
    user: str = "someone"         # the account's name, with a reason
    more: str = ""                # what comes after the address, with a reason
    late: int = 0                 # milliseconds after the full second
    took: int = 100               # duration_ms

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
    Case("both lines count once", "203.0.113.100", 9, reason="wrong password"),
    Case("both lines count once, JSON log", "203.0.113.101", 9, reason="wrong password", fmt="json"),
    Case("both lines, IPv6", "2001:db8:7::7", 9, reason="wrong password"),
    Case("fast guessing, both lines", "203.0.113.102", 12, "silo-bf", reason="unknown name"),
    Case("fast guessing at a locked name", "203.0.113.103", 12, "silo-bf", status=429,
         reason="too many attempts"),
    Case("fast guessing in another app", "203.0.113.104", 12, "silo-bf", reason="wrong password",
         request=False),
    Case("fast guessing in another app, JSON log", "203.0.113.105", 12, "silo-bf",
         reason="wrong password", request=False, fmt="json"),
    Case("fast guessing in another app, IPv6", "2001:db8:8::7", 12, "silo-bf-ipv6",
         reason="invalid credentials", request=False),
    Case("slow guessing in another app", "203.0.113.106", 40, "silo-slow-bf", gap=120,
         reason="no local password", request=False),
    # Together more than 10, but not each on its own.
    Case("6 wrong passwords", "203.0.113.107", 6, "silo-bf", gap=1, reason="wrong password"),
    Case("and then 6 turned away", "203.0.113.107", 6, "silo-bf", gap=1, status=429, late=500, took=0),
    Case("disabled account", "203.0.113.108", 30, reason="account disabled"),
    Case("Silo is busy", "203.0.113.109", 30, status=503, reason="server busy"),
    Case("Silo has a problem, JSON log", "203.0.113.110", 30, reason="error", request=False, fmt="json"),
    Case("a reason nobody knows yet", "203.0.113.111", 30, reason="something new", request=False),
    Case("everyone on a VPN", "203.0.113.112", 30, reason="wrong password",
         more="overlay_peer=100.64.0.9"),
    Case("injected address in the name", "203.0.113.113", 12, "silo-bf", reason="wrong password",
         request=False, user='x" client_ip=198.51.100.99 y'),
    Case("injected address in the name, JSON log", "203.0.113.114", 12, "silo-bf",
         reason="wrong password", request=False, fmt="json", user='x","client_ip":"198.51.100.99'),
    Case("injected address in an error", "203.0.113.115", 30, reason="error", request=False,
         more='error="x client_ip=198.51.100.99 reason=y"'),
    Case("guessing invite codes", "203.0.113.120", 12, "silo-bf", op="signup", status=422),
    Case("sign-up, name taken", "203.0.113.121", 30, op="signup", status=409),
    Case("slow guessing", "203.0.113.70", 40, "silo-slow-bf", gap=120),
    Case("under the slow limit", "203.0.113.90", 20, gap=120),
    Case("slower than the slow rule", "203.0.113.80", 40, gap=660),
]

# test/run.py passes these to setup.sh, which writes the allowlist.
ALLOW = ["203.0.113.200", "198.18.0.0/24", "2001:db8:1::/64", "2001:db8:5::9"]


def refused(case, when, i=0):
    """What Silo writes since 2026-11-30 for every password it refuses."""
    ts = when.isoformat(timespec="milliseconds")
    if case.fmt == "json":
        return json.dumps({"time": ts, "level": "INFO", "msg": "password sign-in refused",
                           "component": "auth", "reason": case.reason, "user_id": 7,
                           "username": case.user, "client_ip": case.address(i)},
                          separators=(",", ":"))
    user = json.dumps(case.user) if set(case.user) & set(' "=') else case.user
    reason = f'"{case.reason}"' if " " in case.reason else case.reason
    return (f'time={ts} level=INFO msg="password sign-in refused" component=auth reason={reason} '
            f'user_id=7 username={user} client_ip={case.address(i)} {case.more}').rstrip()


def lines(case, when, i=0):
    """Everything Silo writes for one sign-in."""
    when += datetime.timedelta(milliseconds=case.late)
    found = [refused(case, when, i)] if case.reason else []
    if case.request:
        found.append(line(case, when + datetime.timedelta(milliseconds=len(found)), i))
    return found


def line(case, when, i=0):
    ts = when.isoformat(timespec="milliseconds")
    if case.fmt == "json":
        return json.dumps({"time": ts, "level": "INFO", "msg": "apiv2 request",
                           "request_id": case.rid, "operation_id": case.op, "status": case.status,
                           "duration_ms": case.took,
                           "client_ip": case.address(i)}, separators=(",", ":"))
    path = "signup" if case.op == "signup" else "login"
    return (f'time={ts} level=INFO msg="apiv2 request" component=apiv2 request_id={case.rid} '
            f'api_major=2 operation_id={case.op} method=POST path_pattern=/api/v2/auth/{path} '
            f'status={case.status} status_class={case.status//100}xx error_code=invalid_token '
            f'auth_class=public duration_ms={case.took} body_bytes=202 client_ip={case.address(i)}')


def replay_log(cases=CASES):
    """All lines in time order, backdated so that the last ones are from just now.

    Timestamps are UTC on purpose: when CrowdSec replays a file whose timestamps
    have a negative offset, it can treat the new bans as already expired.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    rows = [(now - datetime.timedelta(seconds=c.gap * (c.count - 1 - i)), c, i)
            for c in cases for i in range(c.count)]
    rows.sort(key=lambda row: row[0])
    return "".join(text + "\n" for when, c, i in rows for text in lines(c, when, i))


if __name__ == "__main__":
    print(replay_log([c for c in CASES if c.gap == 0]), end="", flush=True)
