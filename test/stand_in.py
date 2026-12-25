#!/usr/bin/env python3
"""A stand-in for Silo that rejects every sign-in and logs it the way Silo does.

It trusts every proxy, so the visitor can be named in X-Forwarded-For.
"""
import datetime
import http.server
import socket
import sys

from lines import CASES, line


class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        self.send_response(401)
        self.end_headers()
        visitor = self.headers.get("X-Forwarded-For") or self.client_address[0]
        visitor = visitor.removeprefix("::ffff:")
        now = datetime.datetime.now(datetime.timezone.utc)
        print(line(CASES[0]._replace(ip=visitor), now), flush=True)

    def log_message(self, *args):
        pass


Server(("::", int(sys.argv[1])), Handler).serve_forever()
