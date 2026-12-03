#!/usr/bin/env python3
"""
gateway.py — minimal reverse proxy that enforces a request-header byte limit,
the way nginx (large_client_header_buffers), AWS ALB, and most API gateways
do by default.

Default limit (8190 bytes) matches nginx's own default large_client_header_buffers
(4 x 8k minus overhead is commonly cited as ~8KB per header line in practice;
many production configs tighten this further). Pass --limit to change it.

Run two of these side by side to show the before/after:
    python gateway.py --port 8080 --limit 4096    # tight, common in older/locked-down configs
    python gateway.py --port 8081 --limit 16384   # fixed, PQC-ready
"""

import argparse
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer


def make_handler(upstream: str, header_limit: int):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            auth = self.headers.get("Authorization", "")
            auth_header_bytes = len(f"Authorization: {auth}")

            if auth_header_bytes > header_limit:
                body = (
                    f"431 Request Header Fields Too Large\n"
                    f"Authorization header is {auth_header_bytes} bytes, "
                    f"gateway limit is {header_limit} bytes.\n"
                ).encode("utf-8")
                self.send_response(431)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            req = urllib.request.Request(
                f"{upstream}{self.path}",
                headers={"Authorization": auth} if auth else {},
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    body = resp.read()
                    self.send_response(resp.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            except urllib.error.HTTPError as e:
                body = e.read()
                self.send_response(e.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, fmt, *args):
            print(f"[gateway:{header_limit}b] {self.address_string()} - {fmt % args}")

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="PQC bloat demo gateway (header-size-limited reverse proxy).")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--upstream", default="http://127.0.0.1:5000")
    parser.add_argument("--limit", type=int, default=4096, help="Max allowed Authorization header bytes.")
    args = parser.parse_args()

    server = HTTPServer(("0.0.0.0", args.port), make_handler(args.upstream, args.limit))
    print(f"[gateway] Listening on :{args.port}, forwarding to {args.upstream}, header limit {args.limit} bytes")
    server.serve_forever()


if __name__ == "__main__":
    main()
