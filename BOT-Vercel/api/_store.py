"""
Persistent State Store & Role-Based Authentication for Google SEO Audit Studio.
Pure Python stdlib + requests (zero extra dependencies).

Storage priority (auto-detected):
  1. Upstash Redis / Vercel KV (KV_REST_API_URL + KV_REST_API_TOKEN or UPSTASH_REDIS_REST_*)
  2. GitHub Repo JSON Sync (GITHUB_TOKEN + GITHUB_REPO, optional GITHUB_STATE_PATH)
  3. Local disk (data/studio_state.json) when running locally, or /tmp/seo_studio_state.json on Vercel.

Auth env vars:
  - SUPERADMIN_USER  (default: "superadmin")
  - SUPERADMIN_PASS  (required for production login)
  - USER_PASS        (optional shared password for normal users; falls back to APP_PASSCODE)
  - SESSION_SECRET   (optional signing key; deterministically derived from SUPERADMIN_PASS if omitted)
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import Counter
from pathlib import Path
from typing import Any

import requests

from _seo_engine import DEFAULT_TRAINING_RULES, normalize_training_rules

ROOT_DIR = Path(__file__).resolve().parent.parent
IS_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
LOCAL_STATE_PATH = Path("/tmp/seo_studio_state.json") if IS_VERCEL else (ROOT_DIR / "data" / "studio_state.json")
STATE_KEY = "seo_studio_state_v1"
TOKEN_TTL_SECONDS = 60 * 60 * 24  # 24 hours

DEFAULT_SCORING_WEIGHTS: dict[str, int] = {
    "on_page": 30,
    "technical": 30,
    "performance": 25,
    "off_page": 15,
}


# ==============================================================================
# 1. PASSWORD HASHING & SIGNED SESSION TOKENS (STATELESS FOR VERCEL)
# ==============================================================================

def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def hash_password(password: str, salt_hex: str | None = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"pbkdf2_sha256${salt.hex()}${digest.hex()}"


def verify_password_hash(password: str, stored_hash: str) -> bool:
    try:
        algo, salt_hex, expected_hex = stored_hash.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        actual = hash_password(password, salt_hex)
        return hmac.compare_digest(actual.encode("utf-8"), stored_hash.encode("utf-8"))
    except Exception:
        return False


def _superadmin_user() -> str:
    return (os.getenv("SUPERADMIN_USER") or "superadmin").strip()


def _superadmin_pass() -> str:
    return (os.getenv("SUPERADMIN_PASS") or "").strip()


def _shared_user_pass() -> str:
    return (os.getenv("USER_PASS") or os.getenv("APP_PASSCODE") or "").strip()


def _session_secret() -> bytes:
    explicit = (os.getenv("SESSION_SECRET") or "").strip()
    if explicit:
        return explicit.encode("utf-8")
    seed = f"seo-studio-v2:{_superadmin_pass()}:{_shared_user_pass()}"
    return hashlib.sha256(seed.encode("utf-8")).digest()


def is_auth_configured() -> bool:
    return bool(_superadmin_pass())


def create_session_token(username: str, role: str) -> str:
    payload = {
        "u": username,
        "role": role,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    raw = _b64u_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64u_encode(hmac.new(_session_secret(), raw.encode("ascii"), hashlib.sha256).digest())
    return f"{raw}.{sig}"


def verify_session_token(token: str) -> dict[str, Any] | None:
    if not token or not is_auth_configured():
        return None
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 2:
        return None
    raw, sig = parts
    expected_sig = _b64u_encode(hmac.new(_session_secret(), raw.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig.encode("ascii"), expected_sig.encode("ascii")):
        return None
    try:
        payload = json.loads(_b64u_decode(raw).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        if payload.get("role") not in {"superadmin", "user"}:
            return None
        return payload
    except Exception:
        return None


def extract_token_from_handler(handler: Any) -> str:
    auth = handler.headers.get("Authorization", "")
    if auth:
        return auth
    return handler.headers.get("X-Auth-Token", "")


def auth_config_status() -> dict[str, Any]:
    mode, label = detect_storage_mode()
    return {
        "auth_configured": is_auth_configured(),
        "has_shared_user_pass": bool(_shared_user_pass()),
        "storage_mode": mode,
        "storage_label": label,
        "is_vercel": IS_VERCEL,
    }


def verify_login(username: str, password: str) -> tuple[bool, dict[str, Any]]:
    if not is_auth_configured():
        return False, {
            "error": "Security setup required: add SUPERADMIN_PASS (and optional USER_PASS) in Vercel → Settings → Environment Variables, then redeploy."
        }
    u = (username or "").strip()
    p = password or ""
    if not u or not p:
        return False, {"error": "Please enter both username and password."}

    # 1. Superadmin login (env vars only — never stored in repo)
    sa_user = _superadmin_user()
    sa_pass = _superadmin_pass()
    if hmac.compare_digest(u.lower().encode("utf-8"), sa_user.lower().encode("utf-8")) and hmac.compare_digest(
        p.encode("utf-8"), sa_pass.encode("utf-8")
    ):
        token = create_session_token(sa_user, "superadmin")
        return True, {"token": token, "user": {"username": sa_user, "role": "superadmin"}}

    # 2. Individual user accounts created in Superadmin Dashboard
    state = load_state()
    for acct in state.get("users", []):
        if acct.get("username", "").lower() == u.lower() and acct.get("password_hash"):
            if verify_password_hash(p, acct["password_hash"]):
                role = "superadmin" if acct.get("role") == "superadmin" else "user"
                token = create_session_token(acct["username"], role)
                return True, {"token": token, "user": {"username": acct["username"], "role": role}}

    # 3. Optional shared normal-user password (USER_PASS or APP_PASSCODE)
    shared = _shared_user_pass()
    if shared and hmac.compare_digest(p.encode("utf-8"), shared.encode("utf-8")):
        # Prevent impersonating the superadmin username via shared password
        if u.lower() == sa_user.lower():
            return False, {"error": "Invalid superadmin password."}
        token = create_session_token(u, "user")
        return True, {"token": token, "user": {"username": u, "role": "user"}}

    return False, {"error": "Invalid username or password."}


# ==============================================================================
# 2. TIERED PERSISTENT STATE STORE
# ==============================================================================

def _kv_config() -> tuple[str, str]:
    url = (os.getenv("KV_REST_API_URL") or os.getenv("UPSTASH_REDIS_REST_URL") or "").strip().rstrip("/")
    tok = (os.getenv("KV_REST_API_TOKEN") or os.getenv("UPSTASH_REDIS_REST_TOKEN") or "").strip()
    return url, tok


def _github_config() -> tuple[str, str, str]:
    tok = (os.getenv("GITHUB_TOKEN") or "").strip()
    repo = (os.getenv("GITHUB_REPO") or "").strip()
    path = (os.getenv("GITHUB_STATE_PATH") or "BOT-Vercel/data/studio_state.json").strip().lstrip("/")
    return tok, repo, path


def detect_storage_mode() -> tuple[str, str]:
    kv_url, kv_tok = _kv_config()
    if kv_url and kv_tok:
        return "kv", "Cloud Persistent (Vercel KV / Upstash Redis)"
    gh_tok, gh_repo, _ = _github_config()
    if gh_tok and gh_repo:
        return "github", f"GitHub Sync ({gh_repo})"
    if IS_VERCEL:
        return "tmp", "Temporary (/tmp) — connect free Vercel KV/Upstash for permanent cloud sync"
    return "local", f"Local Disk ({LOCAL_STATE_PATH.name})"


def default_state() -> dict[str, Any]:
    return {
        "version": 2,
        "updated_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "training_rules": json.loads(json.dumps(DEFAULT_TRAINING_RULES)),
        "scoring_weights": dict(DEFAULT_SCORING_WEIGHTS),
        "users": [],
        "audit_history": [],
        "rule_hits": {},
        "feedback": [],
    }


def normalize_scoring_weights(raw: Any) -> dict[str, int]:
    out = dict(DEFAULT_SCORING_WEIGHTS)
    if isinstance(raw, dict):
        for k in out:
            try:
                out[k] = max(0, min(100, int(raw.get(k, out[k]))))
            except Exception:
                pass
    if sum(out.values()) <= 0:
        return dict(DEFAULT_SCORING_WEIGHTS)
    return out


def _normalize_state(raw: Any) -> dict[str, Any]:
    base = default_state()
    if not isinstance(raw, dict):
        return base
    base["updated_at"] = str(raw.get("updated_at") or base["updated_at"])
    base["training_rules"] = normalize_training_rules(raw.get("training_rules"))
    base["scoring_weights"] = normalize_scoring_weights(raw.get("scoring_weights"))
    base["users"] = [u for u in (raw.get("users") or []) if isinstance(u, dict) and u.get("username")]
    base["audit_history"] = [a for a in (raw.get("audit_history") or []) if isinstance(a, dict)][-200:]
    base["rule_hits"] = raw.get("rule_hits") if isinstance(raw.get("rule_hits"), dict) else {}
    base["feedback"] = [f for f in (raw.get("feedback") or []) if isinstance(f, dict)][-100:]
    return base


def _kv_get() -> dict[str, Any] | None:
    url, tok = _kv_config()
    if not (url and tok):
        return None
    try:
        r = requests.get(f"{url}/get/{STATE_KEY}", headers={"Authorization": f"Bearer {tok}"}, timeout=5)
        if r.status_code == 200:
            res = r.json().get("result")
            if isinstance(res, str) and res.strip():
                return json.loads(res)
            if isinstance(res, dict):
                return res
    except Exception:
        pass
    return None


def _kv_set(state: dict[str, Any]) -> bool:
    url, tok = _kv_config()
    if not (url and tok):
        return False
    try:
        encoded = json.dumps(state, ensure_ascii=False)
        r = requests.post(
            f"{url}/set/{STATE_KEY}",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "text/plain; charset=utf-8"},
            data=encoded.encode("utf-8"),
            timeout=6,
        )
        return r.status_code == 200
    except Exception:
        return False


def _gh_get() -> dict[str, Any] | None:
    tok, repo, path = _github_config()
    if not (tok and repo):
        return None
    try:
        r = requests.get(
            f"https://api.github.com/repos/{repo}/contents/{path}",
            headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"},
            timeout=6,
        )
        if r.status_code == 200:
            data = r.json()
            raw = base64.b64decode(data.get("content", "")).decode("utf-8")
            return json.loads(raw)
    except Exception:
        pass
    return None


def _gh_set(state: dict[str, Any]) -> bool:
    tok, repo, path = _github_config()
    if not (tok and repo):
        return False
    headers = {"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}
    try:
        sha = None
        g = requests.get(f"https://api.github.com/repos/{repo}/contents/{path}", headers=headers, timeout=6)
        if g.status_code == 200:
            sha = g.json().get("sha")
        body: dict[str, Any] = {
            "message": "chore: update SEO bot training state via Superadmin Dashboard",
            "content": base64.b64encode(json.dumps(state, indent=2, ensure_ascii=False).encode("utf-8")).decode("ascii"),
        }
        if sha:
            body["sha"] = sha
        p = requests.put(f"https://api.github.com/repos/{repo}/contents/{path}", headers=headers, json=body, timeout=8)
        return p.status_code in {200, 201}
    except Exception:
        return False


def load_state() -> dict[str, Any]:
    mode, _ = detect_storage_mode()
    raw = None
    if mode == "kv":
        raw = _kv_get()
    elif mode == "github":
        raw = _gh_get()

    if raw is None and LOCAL_STATE_PATH.exists():
        try:
            raw = json.loads(LOCAL_STATE_PATH.read_text(encoding="utf-8"))
        except Exception:
            raw = None

    return _normalize_state(raw)


def save_state(state: dict[str, Any]) -> tuple[bool, str]:
    clean = _normalize_state(state)
    clean["updated_at"] = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mode, label = detect_storage_mode()

    # Always write local/tmp cache so warm reads stay instant
    try:
        LOCAL_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        LOCAL_STATE_PATH.write_text(json.dumps(clean, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass

    if mode == "kv":
        ok = _kv_set(clean)
        return ok, label if ok else "Warning: KV save failed (cached locally in /tmp)."
    if mode == "github":
        ok = _gh_set(clean)
        return ok, label if ok else "Warning: GitHub sync failed (cached locally in /tmp)."
    return True, label


def record_audit_summary(audit: dict[str, Any], username: str) -> None:
    """Append an anonymized audit summary and update rule-hit counters so the bot learns over time."""
    try:
        state = load_state()
        primary = audit.get("primary") or {}
        scores = audit.get("scores") or {}
        open_issues = [i for i in (audit.get("issues") or []) if i.get("severity") != "Passed"]

        issue_titles = [str(i.get("issue") or "")[:90] for i in open_issues[:12]]
        hits = state.get("rule_hits") or {}
        for i in open_issues:
            key = str(i.get("issue") or "")[:80]
            if key:
                hits[key] = int(hits.get(key, 0)) + 1
        state["rule_hits"] = hits

        entry = {
            "id": str(audit.get("audit_id") or f"aud-{int(time.time())}"),
            "at": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "user": username or "user",
            "url": str(primary.get("url") or "")[:200],
            "host": str(primary.get("host") or "")[:100],
            "overall": int(scores.get("overall") or 0),
            "on_page": int(scores.get("on_page") or 0),
            "technical": int(scores.get("technical") or 0),
            "performance": int(scores.get("performance") or 0),
            "off_page": int(scores.get("off_page") or 0),
            "word_count": int((primary.get("readability") or {}).get("word_count") or 0),
            "open_issue_count": len(open_issues),
            "top_issues": issue_titles[:5],
        }
        history = list(state.get("audit_history") or [])
        history.append(entry)
        state["audit_history"] = history[-200:]
        save_state(state)
    except Exception:
        pass


def sanitize_users_for_admin(users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "username": u.get("username", ""),
            "role": u.get("role", "user"),
            "note": u.get("note", ""),
            "created_at": u.get("created_at", ""),
        }
        for u in users
    ]


def build_learning_insights(state: dict[str, Any]) -> dict[str, Any]:
    history = state.get("audit_history") or []
    hits = state.get("rule_hits") or {}
    total_audits = len(history)
    avg_score = round(sum(int(h.get("overall") or 0) for h in history) / total_audits, 1) if total_audits else 0.0
    avg_words = round(sum(int(h.get("word_count") or 0) for h in history) / total_audits) if total_audits else 0
    top_issues = [{"issue": k, "count": int(v)} for k, v in Counter(hits).most_common(10)]

    suggestions: list[dict[str, str]] = []
    current_kb = {str(k.get("title", "")).lower() for k in (state.get("training_rules") or {}).get("knowledge_base", [])}
    for row in top_issues[:5]:
        issue_name = row["issue"]
        cnt = row["count"]
        if cnt < 2:
            continue
        low = issue_name.lower()
        title = f"Auto-Rule: Fix {issue_name[:50]}"
        if title.lower() in current_kb:
            continue
        if "meta description" in low:
            suggestions.append({
                "type": "knowledge_base",
                "title": title,
                "note": "Always craft a 140-155 character meta description with the target keyword and a clear value benefit (seen in multiple audited sites).",
                "reason": f"Triggered {cnt}x across audits",
            })
        elif "title" in low:
            suggestions.append({
                "type": "knowledge_base",
                "title": title,
                "note": "Keep title tags 45-60 characters, front-load the primary keyword, and avoid duplicate titles across pages.",
                "reason": f"Triggered {cnt}x across audits",
            })
        elif "alt" in low or "image" in low:
            suggestions.append({
                "type": "knowledge_base",
                "title": title,
                "note": "Every meaningful image must include concise, descriptive alt text describing what the image shows.",
                "reason": f"Triggered {cnt}x across audits",
            })
        elif "schema" in low or "json-ld" in low:
            suggestions.append({
                "type": "knowledge_base",
                "title": title,
                "note": "Add valid JSON-LD structured data (Organization, WebSite, Article, or FAQPage) to improve rich result eligibility.",
                "reason": f"Triggered {cnt}x across audits",
            })
        elif "thin" in low or "word count" in low:
            suggestions.append({
                "type": "knowledge_base",
                "title": title,
                "note": "Expand thin pages with direct answers, FAQs, and original examples to meet the niche word-count benchmark.",
                "reason": f"Triggered {cnt}x across audits",
            })
        else:
            suggestions.append({
                "type": "knowledge_base",
                "title": title,
                "note": f"Recurring issue detected across {cnt} audits: {issue_name}. Flag this as a top editorial check before publishing.",
                "reason": f"Triggered {cnt}x across audits",
            })

    return {
        "total_audits": total_audits,
        "avg_score": avg_score,
        "avg_word_count": avg_words,
        "top_issues": top_issues,
        "suggestions": suggestions,
    }
