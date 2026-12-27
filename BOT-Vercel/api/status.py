import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import resolve_secret
from _store import auth_config_status, extract_token_from_handler, verify_login, verify_session_token


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        cfg = auth_config_status()
        tok = extract_token_from_handler(self)
        sess = verify_session_token(tok)
        if not sess:
            send_json(self, 200, {**cfg, "authenticated": False, "user": None})
            return

        secrets_info = None
        if sess.get("role") == "superadmin":
            _, gem_owner = resolve_secret("GEMINI_API_KEY")
            _, psi_owner = resolve_secret("PAGESPEED_API_KEY")
            _, opr_owner = resolve_secret("OPEN_PAGERANK_API_KEY")
            secrets_info = {
                "GEMINI_API_KEY": gem_owner,
                "PAGESPEED_API_KEY": psi_owner,
                "OPEN_PAGERANK_API_KEY": opr_owner,
            }

        send_json(
            self,
            200,
            {
                **cfg,
                "authenticated": True,
                "user": {"username": sess["u"], "role": sess["role"]},
                "secrets": secrets_info,
            },
        )

    def do_POST(self) -> None:
        # Backwards-compatible login endpoint
        body = read_json_body(self)
        username = str(body.get("username") or "user").strip()
        password = str(body.get("password") or body.get("passcode") or "")
        ok, payload = verify_login(username, password)
        if not ok:
            send_json(self, 401, {"authorized": False, **payload})
            return
        send_json(self, 200, {"authorized": True, **payload})
