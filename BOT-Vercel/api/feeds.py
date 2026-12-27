import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import send_json
from _seo_engine import fetch_google_live_feeds
from _store import extract_token_from_handler, verify_session_token


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        tok = extract_token_from_handler(self)
        if not verify_session_token(tok):
            send_json(self, 401, {"error": "Unauthorized: please log in first."})
            return
        send_json(self, 200, fetch_google_live_feeds())
