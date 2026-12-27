import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import resolve_secret, run_complete_audit
from _store import extract_token_from_handler, load_state, record_audit_summary, verify_session_token


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        tok = extract_token_from_handler(self)
        sess = verify_session_token(tok)
        if not sess:
            send_json(self, 401, {"error": "Unauthorized: please log in first."})
            return

        body = read_json_body(self)
        url = str(body.get("url") or "")
        keyword = str(body.get("keyword") or "")
        crawl_limit = int(body.get("crawl_limit") or 1)

        # Always apply global Superadmin-trained rules & weights (superadmin may also preview unsaved rules)
        state = load_state()
        if sess.get("role") == "superadmin" and isinstance(body.get("training_rules"), dict) and body.get("training_rules"):
            training_rules = body.get("training_rules")
        else:
            training_rules = state.get("training_rules") or {}
        scoring_weights = state.get("scoring_weights")

        psi_key, _ = resolve_secret("PAGESPEED_API_KEY", self.headers.get("X-User-Psi-Key", ""))
        opr_key, _ = resolve_secret("OPEN_PAGERANK_API_KEY", self.headers.get("X-User-Opr-Key", ""))

        try:
            result = run_complete_audit(url, keyword, crawl_limit, training_rules, psi_key, opr_key, scoring_weights=scoring_weights)
            record_audit_summary(result, sess.get("u", "user"))
            send_json(self, 200, result)
        except ValueError as exc:
            send_json(self, 400, {"error": str(exc)})
        except PermissionError as exc:
            send_json(self, 403, {"error": str(exc)})
        except ConnectionError as exc:
            send_json(self, 502, {"error": str(exc)})
        except Exception as exc:
            send_json(self, 500, {"error": f"Unexpected audit error: {exc}"})
