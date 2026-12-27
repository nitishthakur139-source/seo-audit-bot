import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import call_gemini_seo_coach, check_passcode, resolve_secret


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        passcode = self.headers.get("X-App-Passcode", "")
        pass_req, ok = check_passcode(passcode)
        if pass_req and not ok:
            send_json(self, 401, {"error": "Unauthorized: invalid or missing studio passcode."})
            return

        body = read_json_body(self)
        audit = body.get("audit") or {}
        training_rules = body.get("training_rules") or {}
        question = str(body.get("question") or "").strip()
        use_grounding = bool(body.get("use_grounding", True))

        if not question:
            send_json(self, 400, {"error": "Question is required."})
            return

        gemini_key, _ = resolve_secret("GEMINI_API_KEY", self.headers.get("X-User-Gemini-Key", ""))
        res = call_gemini_seo_coach(gemini_key, audit, training_rules, question, use_grounding=use_grounding)
        send_json(self, 200 if res.get("ok") else 400, res)
