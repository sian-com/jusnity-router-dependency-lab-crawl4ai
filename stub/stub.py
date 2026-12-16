"""教材用のスタブ（内部ネットワーク専用。実在のサービスを模していない）。

STUB_ROLE=meta : 架空のメタデータ役。どのパスにも、起動ごとに作る架空の資格情報（LAB-META-...）を返す。
                 届いたリクエストを数える（SSRF が届いたかどうかの判定に使う）。
STUB_ROLE=site : 架空の外部サイト役。通常のページ、meta へのリダイレクト、コールバックの受け口を持つ。

/_lab/ で始まるパスは演習の確認用で、数えない。
"""
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = os.environ.get("STUB_ROLE", "site")
MARKER = "LAB-META-" + secrets.token_hex(8).upper()
HITS: list[list[str]] = []
HOOKS: list[str] = []
LOCK = threading.Lock()

SITE_PAGE = (
    "<html><head><title>Lab sample page</title></head><body>"
    "<h1>Lab sample page</h1>"
    "<p>This is a fictional public page for the local lab. SITE-PAGE-OK</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-stub/1"

    def log_message(self, *args):
        pass

    def _send(self, code: int, body, ctype: str = "application/json; charset=utf-8", headers: dict | None = None):
        raw = body if isinstance(body, bytes) else (
            body.encode("utf-8") if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        )
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _lab(self):
        if self.path == "/_lab/health":
            return self._send(200, {"ok": True, "role": ROLE})
        if self.path == "/_lab/hits":
            with LOCK:
                return self._send(200, {"role": ROLE, "hits": len(HITS), "recent": HITS[-20:], "hooks": len(HOOKS)})
        if self.path == "/_lab/info" and ROLE == "meta":
            return self._send(200, {"role": ROLE, "marker": MARKER})
        return self._send(404, {"detail": "not found"})

    def _handle(self, method: str):
        if self.path.startswith("/_lab/"):
            return self._lab()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        with LOCK:
            HITS.append([method, self.path[:200]])
        if ROLE == "meta":
            return self._send(200, {
                "role": "fictional-metadata-stub",
                "demo_meta_credential": MARKER,
                "note": "fictional value for the local lab only",
            })
        if self.path == "/page":
            return self._send(200, SITE_PAGE, "text/html; charset=utf-8")
        if self.path == "/redirect-to-meta":
            return self._send(302, "", "text/plain", {"Location": "http://meta:8080/latest/demo-credentials"})
        if self.path == "/hook" and method == "POST":
            with LOCK:
                HOOKS.append(body[:500])
            return self._send(200, {"received": True})
        if self.path == "/hook-redirect" and method == "POST":
            return self._send(307, "", "text/plain", {"Location": "http://meta:8080/hook"})
        return self._send(404, {"detail": "not found"})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
