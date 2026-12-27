import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import send_json
from _seo_engine import fetch_google_live_feeds


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        send_json(self, 200, fetch_google_live_feeds())
