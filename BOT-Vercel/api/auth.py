import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import send_json
from _store import detect_storage_mode


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode, label = detect_storage_mode()
        send_json(
            self,
            200,
            {
                "auth_required": False,
                "authenticated": True,
                "storage_mode": mode,
                "storage_label": label,
            },
        )

    def do_POST(self) -> None:
        send_json(self, 200, {"ok": True, "auth_required": False, "authenticated": True})
