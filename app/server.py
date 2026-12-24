"""SoloShield local server.

Standard library only. Serves the static UI and two JSON endpoints.
No outbound network calls, no analytics, no storage of user input.
Request bodies are never logged.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from checker import check_link_or_message, check_package

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 200_000
SENSITIVITY = os.environ.get("SOLOSHIELD_SENSITIVITY", "standard").lower()
if SENSITIVITY not in ("standard", "strict"):
    SENSITIVITY = "standard"

_STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}

_SECURITY_HEADERS = {
    # frame-ancestors stays open so Pi Desktop (SoloHost) can embed the UI.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors *"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class SoloShieldHandler(BaseHTTPRequestHandler):
    server_version = "SoloShield/0.1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # Method + path only; never headers or bodies (input may be secret).
        self.server.log(f"{self.command} {self.path.split('?')[0]}")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path == "/healthz":
            self._send_json(200, {"status": "ok", "app": "soloshield"})
            return
        entry = _STATIC_FILES.get(path)
        if entry is None:
            self._send_json(404, {"error": "not found"})
            return
        filename, content_type = entry
        file_path = STATIC_DIR / filename
        try:
            body = file_path.read_bytes()
        except OSError:
            self._send_json(500, {"error": "static file missing"})
            return
        self._send(200, body, content_type)

    def do_HEAD(self) -> None:
        path = self.path.split("?")[0]
        entry = _STATIC_FILES.get(path)
        if path == "/healthz":
            body = b'{"status": "ok", "app": "soloshield"}'
            self._send_head(200, len(body), "application/json")
        elif entry is not None:
            file_path = STATIC_DIR / entry[0]
            try:
                size = file_path.stat().st_size
            except OSError:
                self._send_head(500, 0, "text/plain")
                return
            self._send_head(200, size, entry[1])
        else:
            self._send_head(404, 0, "text/plain")

    def _send_head(self, status: int, length: int, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()

    def do_POST(self) -> None:
        path = self.path.split("?")[0]
        if path not in ("/api/check-link", "/api/check-package"):
            self._send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "request too large or empty"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            text = str(payload.get("text", ""))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": "invalid JSON"})
            return
        if path == "/api/check-link":
            result = check_link_or_message(text, SENSITIVITY)
        else:
            result = check_package(text)
        self._send_json(200, result)


class SoloShieldServer(ThreadingHTTPServer):
    daemon_threads = True

    def log(self, message: str) -> None:
        print(message, flush=True)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = SoloShieldServer(("0.0.0.0", port), SoloShieldHandler)
    print(f"SoloShield listening on port {port} "
          f"(sensitivity={SENSITIVITY})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
