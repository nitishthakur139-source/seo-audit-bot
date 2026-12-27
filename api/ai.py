import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import call_gemini_seo_coach, resolve_secret
from _store import extract_token_from_handler, load_state, verify_session_token


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        tok = extract_token_from_handler(self)
        sess = verify_session_token(tok)
        if not sess:
            send_json(self, 401, {"error": "Unauthorized: please log in first."})
            return

        body = read_json_body(self)
        audit = body.get("audit") or {}
        question = str(body.get("question") or "").strip()
        use_grounding = bool(body.get("use_grounding", True))

        if not question:
            send_json(self, 400, {"error": "Question is required."})
            return

        state = load_state()
        if sess.get("role") == "superadmin" and isinstance(body.get("training_rules"), dict) and body.get("training_rules"):
            training_rules = body.get("training_rules")
        else:
            training_rules = state.get("training_rules") or {}

        gemini_key, _ = resolve_secret("GEMINI_API_KEY", self.headers.get("X-User-Gemini-Key", ""))
        res = call_gemini_seo_coach(gemini_key, audit, training_rules, question, use_grounding=use_grounding)
        send_json(self, 200 if res.get("ok") else 400, res)
