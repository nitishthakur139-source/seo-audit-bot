import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import DEFAULT_TRAINING_RULES, check_passcode, resolve_secret


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        _, gem_owner = resolve_secret("GEMINI_API_KEY")
        _, psi_owner = resolve_secret("PAGESPEED_API_KEY")
        _, opr_owner = resolve_secret("OPEN_PAGERANK_API_KEY")
        pass_req, _ = check_passcode("")
        send_json(
            self,
            200,
            {
                "passcode_required": pass_req,
                "secrets": {
                    "GEMINI_API_KEY": gem_owner,
                    "PAGESPEED_API_KEY": psi_owner,
                    "OPEN_PAGERANK_API_KEY": opr_owner,
                },
                "default_training_rules": DEFAULT_TRAINING_RULES,
            },
        )

    def do_POST(self) -> None:
        body = read_json_body(self)
        pass_req, ok = check_passcode(str(body.get("passcode") or ""))
        if pass_req and not ok:
            send_json(self, 401, {"authorized": False, "error": "Incorrect passcode."})
            return
        send_json(self, 200, {"authorized": True})
