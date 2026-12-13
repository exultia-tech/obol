from __future__ import annotations

import json
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from obol_sandbox.imageguard import UnsafeImageError, sanitize_and_resize
from obol_sandbox.logparser import parse_verification_log
from obol_sandbox.ssrf import SsrfBlockedError, validate_public_http_url

MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_IMAGE_BYTES = 10 * 1024 * 1024


class SandboxHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "obol-sandbox"})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if self.path == "/parse-log":
            if length <= 0 or length > MAX_LOG_BYTES:
                self._send_json(400, {"error": "invalid log length"})
                return
            body = self.rfile.read(length)
            parsed = parse_verification_log(body)
            self._send_json(200, parsed.to_dict())
            return

        if self.path == "/proxy-image":
            if length <= 0 or length > 8192:
                self._send_json(400, {"error": "invalid proxy request"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                url, _ips = validate_public_http_url(str(payload["url"]))
                w = int(payload.get("width", 0))
                h = int(payload.get("height", 0))
                req = urllib.request.Request(url, headers={"User-Agent": "ObolImageProxy/1.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw = resp.read(MAX_IMAGE_BYTES + 1)
                if len(raw) > MAX_IMAGE_BYTES:
                    self._send_json(413, {"error": "image exceeds max size"})
                    return
                ct, clean_bytes = sanitize_and_resize(raw, max_width=w, max_height=h)
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(clean_bytes)))
                self.end_headers()
                self.wfile.write(clean_bytes)
            except (SsrfBlockedError, UnsafeImageError, KeyError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                self._send_json(502, {"error": f"upstream fetch error: {exc}"})
            return

        self._send_json(404, {"error": "not found"})

    def _send_json(self, status: int, data: dict) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 9000), SandboxHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
