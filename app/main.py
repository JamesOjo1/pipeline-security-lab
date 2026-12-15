"""Fixed sample service for the pipeline security lab.

Standard-library only, so the dependency surface the pipeline has to
defend is the Python runtime itself. The intentionally vulnerable
counterpart lives in ``vulnerable/`` and is never built or deployed.
"""

from __future__ import annotations

import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_NAME_LENGTH = 64
_NAME_RE = re.compile(r"^[A-Za-z0-9 _.'-]{1,64}$")

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def greet(name: str | None) -> tuple[int, dict]:
    """Validate input instead of reflecting it (the vulnerable/ bug)."""
    if name is None or not _NAME_RE.match(name.strip()):
        return 400, {"error": "name must be 1-64 letters, digits, spaces, or .'-"}
    return 200, {"message": f"Hello, {html.escape(name.strip())}!"}


class Handler(BaseHTTPRequestHandler):
    server_version = "pipeline-lab/1.0"
    sys_version = ""  # do not advertise the Python version

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for header, value in SECURITY_HEADERS.items():
            self.send_header(header, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"status": "ok"})
        elif parsed.path == "/":
            self._send_json(200, {"service": "pipeline-security-lab", "status": "ok"})
        elif parsed.path == "/api/greet":
            names = parse_qs(parsed.query).get("name", [None])
            status, payload = greet(names[0])
            self._send_json(status, payload)
        else:
            self._send_json(404, {"error": "not found"})

    def log_message(self, format: str, *args: object) -> None:
        # Structured-enough access log; never log query strings.
        print(f"{self.command} {urlparse(self.path).path} {args[1] if len(args) > 1 else ''}")


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # nosec B104
    print(f"listening on 0.0.0.0:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
