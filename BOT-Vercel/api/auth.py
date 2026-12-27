import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _store import auth_config_status, extract_token_from_handler, verify_login, verify_session_token


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        cfg = auth_config_status()
        tok = extract_token_from_handler(self)
        sess = verify_session_token(tok)
        if sess:
            send_json(
                self,
                200,
                {
                    **cfg,
                    "authenticated": True,
                    "user": {"username": sess["u"], "role": sess["role"]},
                },
            )
            return
        send_json(self, 200, {**cfg, "authenticated": False, "user": None})

    def do_POST(self) -> None:
        body = read_json_body(self)
        action = str(body.get("action") or "login").lower()
        if action == "logout":
            send_json(self, 200, {"ok": True})
            return

        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        ok, payload = verify_login(username, password)
        if not ok:
            status = 503 if "setup required" in str(payload.get("error", "")).lower() else 401
            send_json(self, status, {"ok": False, **payload})
            return
        send_json(self, 200, {"ok": True, **payload})
