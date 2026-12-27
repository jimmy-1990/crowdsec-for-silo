#!/usr/bin/env python3
"""A stand-in for CrowdSec's central service, so that tests don't register with the real one.

Prints what it's asked for. Its community blocklist has one address. Needs /cert/cert.pem and
/cert/key.pem for api.crowdsec.net.
"""
import http.server
import json
import ssl

BLOCKLIST = {"links": {}, "deleted": [], "new": [{
    "scenario": "crowdsecurity/community-blocklist", "scope": "ip",
    "decisions": [{"value": "198.51.100.77", "duration": "24h"}]}]}
# Not signed. CrowdSec only looks at when it ends.
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjQwMDAwMDAwMDB9.eA"


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        print(self.command, path, flush=True)
        answer = {"message": "OK"}
        if path.endswith("/watchers/login"):
            answer = {"code": 200, "token": TOKEN, "expire": "2096-10-02T07:06:40Z"}
        elif path.endswith("/decisions/stream"):
            answer = BLOCKLIST
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = answer

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain("/cert/cert.pem", "/cert/key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
