"""
Local development server for BOT-Vercel (mirrors Vercel routes on http://127.0.0.1:8000).
Run: python local_dev.py
"""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
PUBLIC_DIR = ROOT / "public"
sys.path.insert(0, str(ROOT / "api"))

import admin as api_admin
import ai as api_ai
import audit as api_audit
import auth as api_auth
import crawl as api_crawl
import feeds as api_feeds
import status as api_status

ROUTE_MAP = {
    "/api/auth": api_auth.handler,
    "/api/status": api_status.handler,
    "/api/audit": api_audit.handler,
    "/api/crawl": api_crawl.handler,
    "/api/admin": api_admin.handler,
    "/api/ai": api_ai.handler,
    "/api/feeds": api_feeds.handler,
}


class LocalRouter(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PUBLIC_DIR), **kwargs)

    def _dispatch(self, method: str) -> bool:
        path = self.path.split("?", 1)[0]
        cls = ROUTE_MAP.get(path)
        if not cls:
            return False
        fn = getattr(cls, f"do_{method}", None)
        if fn:
            fn(self)
        else:
            self.send_error(405)
        return True

    def do_GET(self) -> None:
        if not self._dispatch("GET"):
            if self.path == "/" or not (PUBLIC_DIR / self.path.lstrip("/")).exists():
                self.path = "/index.html"
            super().do_GET()

    def do_POST(self) -> None:
        if not self._dispatch("POST"):
            self.send_error(404)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), LocalRouter)
    print("Serving Vercel-ready Google SEO Audit Studio at http://127.0.0.1:8000")
    server.serve_forever()
