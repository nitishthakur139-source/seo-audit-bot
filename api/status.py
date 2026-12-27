import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import send_json
from _seo_engine import resolve_secret
from _store import detect_storage_mode


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode, label = detect_storage_mode()
        _, gem_owner = resolve_secret("GEMINI_API_KEY")
        _, psi_owner = resolve_secret("PAGESPEED_API_KEY")
        _, opr_owner = resolve_secret("OPEN_PAGERANK_API_KEY")
        send_json(
            self,
            200,
            {
                "auth_required": False,
                "authenticated": True,
                "storage_mode": mode,
                "storage_label": label,
                "secrets": {
                    "GEMINI_API_KEY": gem_owner,
                    "PAGESPEED_API_KEY": psi_owner,
                    "OPEN_PAGERANK_API_KEY": opr_owner,
                },
            },
        )

    def do_POST(self) -> None:
        send_json(self, 200, {"authorized": True, "auth_required": False})
