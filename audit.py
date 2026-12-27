import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import check_passcode, resolve_secret, run_complete_audit


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        passcode = self.headers.get("X-App-Passcode", "")
        pass_req, ok = check_passcode(passcode)
        if pass_req and not ok:
            send_json(self, 401, {"error": "Unauthorized: invalid or missing studio passcode."})
            return

        body = read_json_body(self)
        url = str(body.get("url") or "")
        keyword = str(body.get("keyword") or "")
        crawl_limit = int(body.get("crawl_limit") or 1)
        training_rules = body.get("training_rules") or {}

        psi_key, _ = resolve_secret("PAGESPEED_API_KEY", self.headers.get("X-User-Psi-Key", ""))
        opr_key, _ = resolve_secret("OPEN_PAGERANK_API_KEY", self.headers.get("X-User-Opr-Key", ""))

        try:
            result = run_complete_audit(url, keyword, crawl_limit, training_rules, psi_key, opr_key)
            send_json(self, 200, result)
        except ValueError as exc:
            send_json(self, 400, {"error": str(exc)})
        except PermissionError as exc:
            send_json(self, 403, {"error": str(exc)})
        except ConnectionError as exc:
            send_json(self, 502, {"error": str(exc)})
        except Exception as exc:
            send_json(self, 500, {"error": f"Unexpected audit error: {exc}"})
