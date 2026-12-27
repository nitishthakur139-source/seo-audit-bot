"""
Superadmin Dashboard API (strictly protected: role == "superadmin" only).
Manages global bot training rules, scoring weights, audit history, learning insights,
user accounts, and owner API secrets status.
"""

import datetime as dt
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import GENAI_AVAILABLE, genai, normalize_training_rules, resolve_secret
from _store import (
    build_learning_insights,
    detect_storage_mode,
    extract_token_from_handler,
    hash_password,
    load_state,
    normalize_scoring_weights,
    sanitize_users_for_admin,
    save_state,
    verify_session_token,
)


def _require_superadmin(handler: BaseHTTPRequestHandler) -> dict[str, Any] | None:
    tok = extract_token_from_handler(handler)
    sess = verify_session_token(tok)
    if not sess:
        send_json(handler, 401, {"error": "Unauthorized: please log in."})
        return None
    if sess.get("role") != "superadmin":
        send_json(handler, 403, {"error": "Forbidden: Superadmin access required."})
        return None
    return sess


def _admin_snapshot() -> dict[str, Any]:
    state = load_state()
    mode, label = detect_storage_mode()
    _, gem_owner = resolve_secret("GEMINI_API_KEY")
    _, psi_owner = resolve_secret("PAGESPEED_API_KEY")
    _, opr_owner = resolve_secret("OPEN_PAGERANK_API_KEY")
    return {
        "updated_at": state.get("updated_at"),
        "storage_mode": mode,
        "storage_label": label,
        "training_rules": state.get("training_rules"),
        "scoring_weights": state.get("scoring_weights"),
        "users": sanitize_users_for_admin(state.get("users") or []),
        "audit_history": list(reversed(state.get("audit_history") or [])),
        "insights": build_learning_insights(state),
        "secrets": {
            "GEMINI_API_KEY": gem_owner,
            "PAGESPEED_API_KEY": psi_owner,
            "OPEN_PAGERANK_API_KEY": opr_owner,
        },
    }


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if not _require_superadmin(self):
            return
        send_json(self, 200, _admin_snapshot())

    def do_POST(self) -> None:
        if not _require_superadmin(self):
            return
        body = read_json_body(self)
        action = str(body.get("action") or "").lower()
        state = load_state()

        if action == "save_training":
            if "training_rules" in body:
                state["training_rules"] = normalize_training_rules(body.get("training_rules"))
            if "scoring_weights" in body:
                state["scoring_weights"] = normalize_scoring_weights(body.get("scoring_weights"))
            ok, msg = save_state(state)
            send_json(self, 200 if ok else 500, {"ok": ok, "message": msg, **_admin_snapshot()})
            return

        if action == "import_training":
            incoming = body.get("data") or {}
            if not isinstance(incoming, dict):
                send_json(self, 400, {"error": "Invalid training JSON."})
                return
            state["training_rules"] = normalize_training_rules(incoming.get("training_rules") or incoming)
            if "scoring_weights" in incoming:
                state["scoring_weights"] = normalize_scoring_weights(incoming.get("scoring_weights"))
            ok, msg = save_state(state)
            send_json(self, 200 if ok else 500, {"ok": ok, "message": msg, **_admin_snapshot()})
            return

        if action == "add_user":
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            note = str(body.get("note") or "").strip()[:120]
            if len(username) < 2 or len(password) < 4:
                send_json(self, 400, {"error": "Username (2+ chars) and password (4+ chars) are required."})
                return
            users = list(state.get("users") or [])
            users = [u for u in users if u.get("username", "").lower() != username.lower()]
            users.append(
                {
                    "username": username,
                    "role": "user",
                    "note": note,
                    "password_hash": hash_password(password),
                    "created_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
                }
            )
            state["users"] = users
            ok, msg = save_state(state)
            send_json(self, 200 if ok else 500, {"ok": ok, "message": f"User '{username}' saved. ({msg})", **_admin_snapshot()})
            return

        if action == "delete_user":
            username = str(body.get("username") or "").strip()
            state["users"] = [u for u in (state.get("users") or []) if u.get("username", "").lower() != username.lower()]
            ok, msg = save_state(state)
            send_json(self, 200 if ok else 500, {"ok": ok, "message": f"User '{username}' removed. ({msg})", **_admin_snapshot()})
            return

        if action == "clear_history":
            state["audit_history"] = []
            state["rule_hits"] = {}
            ok, msg = save_state(state)
            send_json(self, 200 if ok else 500, {"ok": ok, "message": f"History cleared. ({msg})", **_admin_snapshot()})
            return

        if action == "auto_suggest":
            insights = build_learning_insights(state)
            suggestions = list(insights.get("suggestions") or [])
            gemini_key, _ = resolve_secret("GEMINI_API_KEY", self.headers.get("X-User-Gemini-Key", ""))
            ai_note = ""
            if gemini_key and GENAI_AVAILABLE and insights["top_issues"]:
                try:
                    top_txt = "\n".join(f"- {r['issue']} ({r['count']}x)" for r in insights["top_issues"][:8])
                    prompt = (
                        "You are an SEO audit trainer. Based on these recurring issues seen across audited sites, "
                        "suggest 3 concise, high-impact SEO training rules for our bot's Knowledge Base. "
                        "Format each line strictly as: TITLE | NOTE\n\n" + top_txt
                    )
                    client = genai.Client(api_key=gemini_key)
                    resp = client.models.generate_content(model="gemini-2.5-flash", contents=prompt)
                    for line in (resp.text or "").splitlines():
                        if "|" in line:
                            t, n = line.split("|", 1)
                            t = t.strip(" -*0123456789.").strip()
                            n = n.strip()
                            if t and n:
                                suggestions.append({"type": "knowledge_base", "title": t[:80], "note": n[:280], "reason": "Gemini AI Suggestion"})
                    ai_note = "Enhanced with Gemini 2.5 Flash suggestions."
                except Exception as exc:
                    ai_note = f"Used deterministic rule mining (Gemini unavailable: {str(exc)[:60]})."
            send_json(self, 200, {"ok": True, "suggestions": suggestions, "note": ai_note or "Deterministic pattern analysis complete."})
            return

        send_json(self, 400, {"error": f"Unknown admin action: {action}"})
