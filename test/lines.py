#!/usr/bin/env python3
"""Print synthetic Silo log lines. Addresses are from documentation and private ranges."""
import datetime

def line(ip, status, op="login", rid="0123456789abcdef"):
    ts = datetime.datetime.now().astimezone().isoformat(timespec="milliseconds")
    print(f'time={ts} level=INFO msg="apiv2 request" component=apiv2 request_id={rid} '
          f'api_major=2 operation_id={op} method=POST path_pattern=/api/v2/auth/login '
          f'status={status} status_class={status//100}xx error_code=invalid_token auth_class=public '
          f'duration_ms=100 body_bytes=202 client_ip={ip}', flush=True)

for _ in range(12): line("203.0.113.10", 401)          # guessing: ban
for _ in range(9):  line("203.0.113.20", 401)          # under the threshold: no ban
for _ in range(30): line("203.0.113.30", 200)          # successful sign-ins: no ban
for _ in range(30): line("203.0.113.40", 401, op="getMe")   # expired tokens: no ban
for _ in range(30): line("192.168.1.50", 401)          # LAN address: no ban
for _ in range(30):                                    # injected address: no ban
    line("203.0.113.50", 200, rid='"x client_ip=198.51.100.99 status=401"')
for i in range(12):                                    # JSON log format: ban
    ts = datetime.datetime.now().astimezone().isoformat()
    print('{"time":"%s","level":"INFO","msg":"apiv2 request","operation_id":"login","status":401,"client_ip":"203.0.113.60"}' % ts, flush=True)
