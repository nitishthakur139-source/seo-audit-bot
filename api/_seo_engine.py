"""
Shared SEO Audit Engine for Vercel Serverless Functions & Local Dev Server.
100% legal: strictly respects robots.txt, never scrapes Google SERPs, never bypasses anti-bot gates.
"""

from __future__ import annotations

import datetime as dt
import hmac
import html
import ipaddress
import json
import os
import re
import socket
import time
import urllib.robotparser
import xml.etree.ElementTree as ET
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Comment
from dotenv import load_dotenv

try:
    from google import genai
    from google.genai import types as genai_types

    GENAI_AVAILABLE = True
except ImportError:
    genai = None
    genai_types = None
    GENAI_AVAILABLE = False

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=ROOT_DIR / ".env", override=False)

USER_AGENT = "GoogleSEOAuditStudio/1.0 (+https://developers.google.com/search/docs; polite-audit)"
REQUEST_TIMEOUT = 8
MAX_CRAWL_PAGES = 15

GOOGLE_BLOG_RSS_URLS = [
    "https://developers.google.com/search/blog/feed.xml",
    "https://developers.google.com/search/updates/search_docs_updates.rss",
]
GOOGLE_STATUS_ATOM_URL = "https://status.search.google.com/en/feed.atom"
PSI_ENDPOINT = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
OPEN_PAGERANK_ENDPOINT = "https://openpagerank.com/api/v1.0/getPageRank"

SKIP_EXTENSIONS = {
    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico",
    ".css", ".js", ".mjs", ".json", ".xml", ".zip", ".rar", ".7z",
    ".mp3", ".mp4", ".avi", ".mov", ".woff", ".woff2", ".ttf", ".eot",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}

STOPWORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and",
    "any", "are", "aren't", "as", "at", "be", "because", "been", "before", "being",
    "below", "between", "both", "but", "by", "can", "can't", "cannot", "could",
    "did", "didn't", "do", "does", "doesn't", "doing", "don't", "down", "during",
    "each", "few", "for", "from", "further", "get", "got", "had", "hadn't", "has",
    "hasn't", "have", "haven't", "having", "he", "her", "here", "hers", "herself",
    "him", "himself", "his", "how", "i", "if", "in", "into", "is", "isn't", "it",
    "its", "itself", "just", "let's", "like", "me", "more", "most", "mustn't", "my",
    "myself", "no", "nor", "not", "now", "of", "off", "on", "once", "only", "or",
    "other", "our", "ours", "ourselves", "out", "over", "own", "same", "shan't",
    "she", "should", "shouldn't", "so", "some", "such", "than", "that", "the",
    "their", "theirs", "them", "themselves", "then", "there", "these", "they",
    "this", "those", "through", "to", "too", "under", "until", "up", "us", "use",
    "very", "was", "wasn't", "we", "were", "weren't", "what", "when", "where",
    "which", "while", "who", "whom", "why", "will", "with", "won't", "would",
    "wouldn't", "you", "your", "yours", "yourself", "yourselves",
}

SOCIAL_PLATFORMS = {
    "linkedin.com": "LinkedIn",
    "twitter.com": "X (Twitter)",
    "x.com": "X (Twitter)",
    "facebook.com": "Facebook",
    "instagram.com": "Instagram",
    "youtube.com": "YouTube",
    "youtu.be": "YouTube",
    "github.com": "GitHub",
    "tiktok.com": "TikTok",
    "pinterest.com": "Pinterest",
}

DEFAULT_TRAINING_RULES: dict[str, Any] = {
    "niche": "General Authority Website",
    "min_word_count": 600,
    "custom_instructions": (
        "Prioritize Google Helpful Content & People-First standards, clear scannable headings, "
        "direct answers near the top, and strong internal linking."
    ),
    "must_include": [
        {"word": "contact", "reason": "Signals real-world accountability and supports Google E-E-A-T trust."},
    ],
    "avoid_words": [
        {"word": "click here", "reason": "Vague anchor text hurts accessibility and gives Google zero topic context."},
        {"word": "guarantee #1", "reason": "Unrealistic SEO or marketing claims reduce user trust."},
    ],
    "knowledge_base": [
        {
            "id": "kb-default-1",
            "title": "People-First Content Rule",
            "note": "Lead with the direct answer in the first 100 words before expanding into supporting sections.",
            "created_at": "2026-01-01 09:00",
        }
    ],
}


def resolve_secret(env_name: str, header_override: str = "") -> tuple[str, bool]:
    """Return (secret_value, is_owner_configured). Never exposes owner secrets."""
    owner_val = os.getenv(env_name, "").strip()
    if owner_val:
        return owner_val, True
    user_val = (header_override or "").strip()
    return user_val, False


def check_passcode(provided: str) -> tuple[bool, bool]:
    """Return (passcode_required, authorized)."""
    expected = os.getenv("APP_PASSCODE", "").strip()
    if not expected:
        return False, True
    ok = hmac.compare_digest((provided or "").encode("utf-8"), expected.encode("utf-8"))
    return True, ok


def normalize_training_rules(raw: Any) -> dict[str, Any]:
    """Sanitize incoming training rules payload."""
    base = json.loads(json.dumps(DEFAULT_TRAINING_RULES))
    if not isinstance(raw, dict):
        return base
    base["niche"] = str(raw.get("niche") or base["niche"])
    try:
        base["min_word_count"] = max(50, min(10000, int(raw.get("min_word_count", base["min_word_count"]))))
    except Exception:
        pass
    base["custom_instructions"] = str(raw.get("custom_instructions") or "")

    def _clean_word_rules(items: Any) -> list[dict[str, str]]:
        cleaned = []
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict) and str(it.get("word", "")).strip():
                    cleaned.append(
                        {
                            "word": str(it["word"]).strip(),
                            "reason": str(it.get("reason") or "Custom editorial/SEO rule").strip(),
                        }
                    )
        return cleaned

    if "must_include" in raw:
        base["must_include"] = _clean_word_rules(raw.get("must_include"))
    if "avoid_words" in raw:
        base["avoid_words"] = _clean_word_rules(raw.get("avoid_words"))

    kb = []
    if isinstance(raw.get("knowledge_base"), list):
        for entry in raw["knowledge_base"]:
            if isinstance(entry, dict) and str(entry.get("note", "")).strip():
                kb.append(
                    {
                        "id": str(entry.get("id") or f"kb-{int(time.time() * 1000)}"),
                        "title": str(entry.get("title") or "Custom SEO Note").strip(),
                        "note": str(entry["note"]).strip(),
                        "created_at": str(entry.get("created_at") or dt.datetime.now().strftime("%Y-%m-%d %H:%M")),
                    }
                )
    base["knowledge_base"] = kb
    return base


def _is_private_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if not h or h in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        pass
    try:
        for info in socket.getaddrinfo(h, None):
            ip_str = info[4][0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True
    except Exception:
        pass
    return False


def normalize_url(raw_url: str) -> tuple[str | None, str | None]:
    """Validate and normalize a public HTTP/HTTPS URL with SSRF protection."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return None, "Please enter a website URL to audit."
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = "https://" + cleaned
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None, "That doesn't look like a valid web address (example: https://example.com)."
    host = (parsed.hostname or "").lower()
    if _is_private_host(host):
        return None, "Please enter a public website URL (local or private network addresses cannot be audited)."
    return parsed.geturl(), None


def count_syllables(word: str) -> int:
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    vowels = re.findall(r"[aeiouy]{1,2}", w)
    return max(1, len(vowels))


def compute_readability(text: str) -> dict[str, Any]:
    tokens = re.findall(r"\b[a-zA-Z0-9']+\b", text)
    words = len(tokens)
    sentences = max(1, len([s for s in re.split(r"[.!?]+", text) if s.strip()]))
    syllables = sum(count_syllables(tok) for tok in tokens)

    if words == 0:
        flesch = 0.0
    else:
        flesch = 206.835 - 1.015 * (words / sentences) - 84.6 * (syllables / words)
        flesch = round(max(0.0, min(100.0, flesch)), 1)

    if flesch >= 70:
        level = "Easy to Read (Conversational)"
    elif flesch >= 55:
        level = "Standard (Clear Web Copy)"
    elif flesch >= 35:
        level = "Fairly Difficult (Technical/Academic)"
    else:
        level = "Very Difficult (Dense Copy)"

    read_seconds = max(1, round((words / 200.0) * 60)) if words > 0 else 0
    if read_seconds < 60:
        read_time_str = f"{read_seconds} sec"
    else:
        mins = read_seconds // 60
        secs = read_seconds % 60
        read_time_str = f"{mins} min {secs} sec" if secs else f"{mins} min"

    return {
        "word_count": words,
        "sentence_count": sentences if words > 0 else 0,
        "syllable_count": syllables,
        "flesch_score": flesch,
        "readability_label": level,
        "reading_time": read_time_str,
        "tokens": tokens,
    }


def extract_ngrams(tokens: list[str], top_n: int = 15) -> tuple[list[list[Any]], list[list[Any]]]:
    alpha_tokens = [t.lower().strip("'") for t in tokens if len(t.strip("'")) >= 3 and not t.isdigit()]
    filtered = [t for t in alpha_tokens if t not in STOPWORDS]
    unigrams = [[w, c] for w, c in Counter(filtered).most_common(top_n)]

    bigrams_list = []
    for i in range(len(alpha_tokens) - 1):
        w1, w2 = alpha_tokens[i], alpha_tokens[i + 1]
        if w1 not in STOPWORDS and w2 not in STOPWORDS:
            bigrams_list.append(f"{w1} {w2}")
    bigrams = [[p, c] for p, c in Counter(bigrams_list).most_common(top_n)]
    return unigrams, bigrams


def make_soup(html_text: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(html_text, "lxml")
    except Exception:
        return BeautifulSoup(html_text, "html.parser")


def extract_clean_visible_text(soup: BeautifulSoup) -> str:
    clone = make_soup(str(soup))
    body = clone.body or clone
    for tag_name in ["script", "style", "noscript", "svg", "iframe", "template", "canvas"]:
        for tag in body.find_all(tag_name):
            tag.decompose()
    for comment in body.find_all(string=lambda s: isinstance(s, Comment)):
        comment.extract()
    raw_text = body.get_text(separator=" ", strip=True)
    return re.sub(r"\s+", " ", raw_text).strip()


def contains_phrase(haystack: str, phrase: str) -> bool:
    if not haystack or not phrase:
        return False
    pattern = r"(?<!\w)" + re.escape(phrase.strip().lower()) + r"(?!\w)"
    return bool(re.search(pattern, haystack.lower()))


def count_phrase(haystack: str, phrase: str) -> int:
    if not haystack or not phrase:
        return 0
    pattern = r"(?<!\w)" + re.escape(phrase.strip().lower()) + r"(?!\w)"
    return len(re.findall(pattern, haystack.lower()))


def fetch_robots_txt(origin: str, session: requests.Session) -> dict[str, Any]:
    robots_url = f"{origin}/robots.txt"
    rp = urllib.robotparser.RobotFileParser()
    info: dict[str, Any] = {
        "url": robots_url,
        "exists": False,
        "status_code": None,
        "sitemaps": [],
        "crawl_delay": None,
        "error": None,
        "parser": rp,
        "access_restricted": False,
    }
    try:
        resp = session.get(robots_url, timeout=6, allow_redirects=True)
        info["status_code"] = resp.status_code
        if resp.status_code == 200:
            info["exists"] = True
            text = resp.text[:50000]
            rp.parse(text.splitlines())
            info["sitemaps"] = re.findall(r"(?im)^sitemap:\s*(\S+)", text)
            delay_match = re.search(r"(?im)^crawl-delay:\s*([0-9]+(?:\.[0-9]+)?)", text)
            if delay_match:
                info["crawl_delay"] = min(1.5, float(delay_match.group(1)))
        elif resp.status_code in {401, 403}:
            info["access_restricted"] = True
            info["error"] = f"robots.txt returned HTTP {resp.status_code} (access restricted)."
        elif resp.status_code == 404:
            rp.parse([])
        else:
            info["error"] = f"robots.txt returned HTTP {resp.status_code}."
            rp.parse([])
    except requests.RequestException as exc:
        info["error"] = f"Could not fetch robots.txt: {exc}"
        rp.parse([])
    return info


def is_allowed_by_robots(robots_info: dict[str, Any], url: str) -> bool:
    if robots_info.get("access_restricted"):
        return False
    rp: urllib.robotparser.RobotFileParser = robots_info["parser"]
    try:
        return rp.can_fetch(USER_AGENT, url) and rp.can_fetch("*", url)
    except Exception:
        return True


def fetch_sitemap_info(origin: str, robots_sitemaps: list[str], session: requests.Session) -> dict[str, Any]:
    candidates = list(dict.fromkeys(robots_sitemaps + [f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml"]))
    result: dict[str, Any] = {
        "found": False,
        "url": candidates[0] if candidates else f"{origin}/sitemap.xml",
        "status_code": None,
        "valid_xml": False,
        "type": None,
        "url_count": 0,
        "error": None,
    }
    for cand in candidates:
        try:
            resp = session.get(cand, timeout=6, allow_redirects=True)
            result["url"] = cand
            result["status_code"] = resp.status_code
            if resp.status_code == 200 and resp.text.strip():
                try:
                    root = ET.fromstring(resp.content)
                    tag = root.tag.lower()
                    locs = [el.text.strip() for el in root.findall(".//{*}loc") if el.text]
                    result["found"] = True
                    result["valid_xml"] = True
                    result["type"] = "Sitemap Index" if "sitemapindex" in tag else "URL Set"
                    result["url_count"] = len(locs)
                    result["error"] = None
                    return result
                except ET.ParseError as exc:
                    result["found"] = True
                    result["valid_xml"] = False
                    result["error"] = f"Sitemap returned HTTP 200 but XML failed to parse: {exc}"
                    return result
        except requests.RequestException as exc:
            result["error"] = str(exc)
    if not result["found"] and not result["error"]:
        result["error"] = "No accessible sitemap.xml found at standard paths or robots.txt."
    return result


def polite_fetch_page(url: str, session: requests.Session) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        resp = session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        chain = [{"url": r.url, "status_code": r.status_code} for r in resp.history]
        chain.append({"url": resp.url, "status_code": resp.status_code})

        content_type = resp.headers.get("Content-Type", "")
        is_html = "text/html" in content_type.lower() or "application/xhtml" in content_type.lower()
        return {
            "requested_url": url,
            "final_url": resp.url,
            "status_code": resp.status_code,
            "response_time_ms": elapsed_ms,
            "redirect_chain": chain,
            "redirect_hops": len(resp.history),
            "content_type": content_type,
            "is_html": is_html,
            "content_encoding": resp.headers.get("Content-Encoding", ""),
            "x_robots_tag": resp.headers.get("X-Robots-Tag", ""),
            "size_kb": round(len(resp.content) / 1024.0, 1),
            "html": resp.text if is_html else "",
            "error": None,
        }
    except requests.RequestException as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        return {
            "requested_url": url,
            "final_url": url,
            "status_code": None,
            "response_time_ms": elapsed_ms,
            "redirect_chain": [],
            "redirect_hops": 0,
            "content_type": "",
            "is_html": False,
            "content_encoding": "",
            "x_robots_tag": "",
            "size_kb": 0.0,
            "html": "",
            "error": str(exc),
        }


def check_links_batch(links: list[dict[str, str]], robots_info: dict[str, Any]) -> list[dict[str, Any]]:
    internal_seen: dict[str, dict[str, str]] = {}
    external_seen: dict[str, dict[str, str]] = {}
    for item in links:
        href = item["url"]
        if item["type"] == "Internal":
            if href not in internal_seen and len(internal_seen) < 20:
                internal_seen[href] = item
        else:
            if href not in external_seen and len(external_seen) < 12:
                external_seen[href] = item

    targets = list(internal_seen.values()) + list(external_seen.values())
    if not targets:
        return []

    def _probe(link_item: dict[str, str]) -> dict[str, Any]:
        href = link_item["url"]
        if link_item["type"] == "Internal" and not is_allowed_by_robots(robots_info, href):
            return {**link_item, "status_code": "Skipped", "broken": False, "note": "Disallowed by robots.txt"}
        headers = {"User-Agent": USER_AGENT}
        try:
            r = requests.head(href, headers=headers, timeout=5, allow_redirects=True)
            if r.status_code in {403, 405, 501}:
                with requests.get(href, headers=headers, timeout=5, allow_redirects=True, stream=True) as r2:
                    broken = r2.status_code >= 400
                    return {**link_item, "status_code": r2.status_code, "broken": broken, "note": "OK" if not broken else f"HTTP {r2.status_code}"}
            broken = r.status_code >= 400
            return {**link_item, "status_code": r.status_code, "broken": broken, "note": "OK" if not broken else f"HTTP {r.status_code}"}
        except requests.RequestException as exc:
            return {**link_item, "status_code": "Error", "broken": True, "note": str(exc)[:110]}

    results = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for fut in as_completed([pool.submit(_probe, t) for t in targets]):
            results.append(fut.result())
    return results


def analyze_page_deep(page_data: dict[str, Any], target_keyword: str, training_rules: dict[str, Any]) -> dict[str, Any]:
    url = page_data["final_url"]
    parsed_url = urlparse(url)
    base_host = (parsed_url.hostname or "").lower()
    base_apex = base_host[4:] if base_host.startswith("www.") else base_host
    soup = make_soup(page_data["html"])

    title_tag = soup.find("title")
    title = title_tag.get_text(" ", strip=True) if title_tag else ""

    meta_desc = ""
    meta_desc_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    if meta_desc_tag and meta_desc_tag.get("content"):
        meta_desc = meta_desc_tag["content"].strip()

    canonical_tags = soup.find_all(
        "link",
        attrs={"rel": lambda v: v and "canonical" in [x.lower() for x in (v if isinstance(v, list) else [v])]},
    )
    canonicals = [c.get("href", "").strip() for c in canonical_tags if c.get("href")]
    canonical_url = urljoin(url, canonicals[0]) if canonicals else ""
    canonical_matches = bool(canonical_url and canonical_url.rstrip("/") == url.rstrip("/"))

    robots_directives = []
    for m in soup.find_all("meta", attrs={"name": re.compile(r"^(robots|googlebot)$", re.I)}):
        if m.get("content"):
            robots_directives.append(m["content"].strip().lower())
    if page_data.get("x_robots_tag"):
        robots_directives.append(page_data["x_robots_tag"].lower())
    robots_combined = " , ".join(robots_directives)
    has_noindex = "noindex" in robots_combined

    viewport_tag = soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})
    viewport_content = viewport_tag.get("content", "").strip() if viewport_tag else ""
    has_mobile_viewport = "width=device-width" in viewport_content.lower()

    html_tag = soup.find("html")
    html_lang = (html_tag.get("lang") or "").strip() if html_tag else ""

    charset = ""
    charset_meta = soup.find("meta", attrs={"charset": True})
    if charset_meta:
        charset = str(charset_meta.get("charset", "")).strip()
    elif "charset=" in page_data.get("content_type", "").lower():
        m_cs = re.search(r"charset=([^\s;]+)", page_data["content_type"], re.I)
        if m_cs:
            charset = m_cs.group(1)

    mixed_content = []
    if parsed_url.scheme == "https":
        for el in soup.find_all(["img", "script", "link"]):
            attr = "href" if el.name == "link" else "src"
            val = (el.get(attr) or "").strip()
            if val.lower().startswith("http://"):
                mixed_content.append(val)

    head_tag = soup.find("head")
    blocking_scripts = 0
    if head_tag:
        for sc in head_tag.find_all("script", src=True):
            if not sc.has_attr("async") and not sc.has_attr("defer") and (sc.get("type") or "").lower() != "module":
                blocking_scripts += 1

    json_ld_blocks = soup.find_all("script", attrs={"type": re.compile(r"application/ld\+json", re.I)})
    schema_types: list[str] = []
    schema_errors: list[str] = []
    valid_json_ld_count = 0
    for idx, block in enumerate(json_ld_blocks, start=1):
        raw_json = (block.string or block.get_text() or "").strip()
        if not raw_json:
            continue
        try:
            parsed_ld = json.loads(raw_json)
            valid_json_ld_count += 1
            objs = parsed_ld if isinstance(parsed_ld, list) else [parsed_ld]
            for obj in objs:
                if isinstance(obj, dict):
                    if "@type" in obj:
                        t = obj["@type"]
                        schema_types.extend(t if isinstance(t, list) else [str(t)])
                    if "@graph" in obj and isinstance(obj["@graph"], list):
                        for g in obj["@graph"]:
                            if isinstance(g, dict) and "@type" in g:
                                gt = g["@type"]
                                schema_types.extend(gt if isinstance(gt, list) else [str(gt)])
        except json.JSONDecodeError as exc:
            schema_errors.append(f"JSON-LD block #{idx} syntax error: {exc.msg}")

    clean_text = extract_clean_visible_text(soup)
    readability = compute_readability(clean_text)
    unigrams, bigrams = extract_ngrams(readability["tokens"], top_n=15)
    first_100_words = " ".join(clean_text.split()[:100])

    headings: list[dict[str, Any]] = []
    skipped_levels: list[str] = []
    prev_level = 0
    for h_tag in soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
        level = int(h_tag.name[1])
        h_text = re.sub(r"\s+", " ", h_tag.get_text(" ", strip=True))
        note = "OK"
        if not h_text:
            note = "Empty heading tag"
        elif prev_level > 0 and level - prev_level > 1:
            skipped_levels.append(f"Skipped heading level: H{prev_level} -> H{level} ('{h_text[:45]}')")
            note = f"Skipped from H{prev_level}"
        headings.append(
            {
                "level": f"H{level}",
                "level_num": level,
                "text": h_text,
                "words": len(h_text.split()) if h_text else 0,
                "note": note,
            }
        )
        prev_level = level

    h1_texts = [h["text"] for h in headings if h["level"] == "H1" and h["text"]]
    subheading_texts = " ".join(h["text"] for h in headings if h["level_num"] >= 2)

    imgs = soup.find_all("img")
    missing_alt_srcs: list[str] = []
    valid_alt_texts: list[str] = []
    for img in imgs:
        src = (img.get("src") or img.get("data-src") or "").strip()
        if not img.has_attr("alt"):
            missing_alt_srcs.append(urljoin(url, src) if src else "(no src)")
        else:
            alt_val = (img.get("alt") or "").strip()
            if alt_val:
                valid_alt_texts.append(alt_val)

    kw = (target_keyword or "").strip()
    kw_checks: dict[str, Any] = {"provided": bool(kw), "keyword": kw}
    if kw:
        body_count = count_phrase(clean_text, kw)
        wc = max(1, readability["word_count"])
        density = round((body_count * len(kw.split()) / wc) * 100.0, 2)
        kw_checks.update(
            {
                "in_title": contains_phrase(title, kw),
                "in_meta_desc": contains_phrase(meta_desc, kw),
                "in_h1": any(contains_phrase(h, kw) for h in h1_texts),
                "in_subheadings": contains_phrase(subheading_texts, kw),
                "in_url": contains_phrase(parsed_url.path.replace("-", " ").replace("_", " "), kw),
                "in_first_100": contains_phrase(first_100_words, kw),
                "in_img_alt": any(contains_phrase(a, kw) for a in valid_alt_texts),
                "body_count": body_count,
                "density_pct": density,
            }
        )

    internal_links: list[dict[str, str]] = []
    external_links: list[dict[str, str]] = []
    outbound_domains: Counter[str] = Counter()
    nofollow_external = 0
    social_profiles: dict[str, str] = {}

    for a in soup.find_all("a", href=True):
        raw_href = a["href"].strip()
        if not raw_href or raw_href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        abs_url = urljoin(url, raw_href)
        p = urlparse(abs_url)
        if p.scheme not in {"http", "https"}:
            continue
        ext = os.path.splitext(p.path.lower())[1]
        anchor = re.sub(r"\s+", " ", a.get_text(" ", strip=True))[:80] or "(no anchor text)"
        rel_vals = [r.lower() for r in (a.get("rel") or [])]

        link_host = (p.hostname or "").lower()
        link_apex = link_host[4:] if link_host.startswith("www.") else link_host
        if link_apex == base_apex or link_host.endswith("." + base_apex):
            if ext not in SKIP_EXTENSIONS:
                internal_links.append({"url": abs_url, "anchor": anchor, "source": url, "type": "Internal"})
        else:
            external_links.append({"url": abs_url, "anchor": anchor, "source": url, "type": "External"})
            if link_host:
                outbound_domains[link_host] += 1
            if any(x in rel_vals for x in ("nofollow", "ugc", "sponsored")):
                nofollow_external += 1
            for dom, label in SOCIAL_PLATFORMS.items():
                if link_host == dom or link_host.endswith("." + dom):
                    if label not in social_profiles:
                        social_profiles[label] = abs_url

    all_link_text = " ".join((l["url"] + " " + l["anchor"]).lower() for l in internal_links + external_links)
    eeat_signals = {
        "https": parsed_url.scheme == "https",
        "about_page": bool(re.search(r"\b(about|who-we-are|our-story|team)\b", all_link_text)),
        "contact_page": bool(re.search(r"\b(contact|support|help|get-in-touch)\b", all_link_text)),
        "privacy_policy": bool(re.search(r"\bprivacy\b", all_link_text)),
        "terms_policy": bool(re.search(r"\b(terms|disclaimer|editorial)\b", all_link_text)),
        "author_byline": bool(
            soup.find(attrs={"rel": re.compile(r"author", re.I)})
            or soup.find(class_=re.compile(r"(author|byline)", re.I))
            or any(t in {"Person", "Article", "BlogPosting", "NewsArticle"} for t in schema_types)
        ),
        "org_or_person_schema": any(t in {"Organization", "LocalBusiness", "Person", "WebSite"} for t in schema_types),
        "outbound_citations": len(outbound_domains) > 0,
    }

    og_tags = {
        m.get("property", "").lower().strip(): m["content"].strip()
        for m in soup.find_all("meta", attrs={"property": re.compile(r"^og:", re.I)})
        if m.get("property") and m.get("content")
    }
    twitter_tags = {
        m.get("name", "").lower().strip(): m["content"].strip()
        for m in soup.find_all("meta", attrs={"name": re.compile(r"^twitter:", re.I)})
        if m.get("name") and m.get("content")
    }

    min_words = int(training_rules.get("min_word_count", 600))
    must_results = [
        {"word": it["word"], "reason": it["reason"], "found": count_phrase(clean_text, it["word"]) > 0, "count": count_phrase(clean_text, it["word"])}
        for it in training_rules.get("must_include", [])
    ]
    avoid_results = [
        {"word": it["word"], "reason": it["reason"], "found": count_phrase(clean_text, it["word"]) > 0, "count": count_phrase(clean_text, it["word"])}
        for it in training_rules.get("avoid_words", [])
    ]

    # Exclude raw tokens list from serialized response to keep payload compact
    readability_clean = {k: v for k, v in readability.items() if k != "tokens"}

    return {
        "url": url,
        "host": base_host,
        "status_code": page_data["status_code"],
        "response_time_ms": page_data["response_time_ms"],
        "redirect_chain": page_data["redirect_chain"],
        "redirect_hops": page_data["redirect_hops"],
        "content_encoding": page_data["content_encoding"],
        "size_kb": page_data["size_kb"],
        "title": title,
        "title_length": len(title),
        "meta_description": meta_desc,
        "meta_desc_length": len(meta_desc),
        "canonical_url": canonical_url,
        "canonical_count": len(canonicals),
        "canonical_matches": canonical_matches,
        "has_noindex": has_noindex,
        "robots_directives": robots_combined,
        "has_mobile_viewport": has_mobile_viewport,
        "viewport_content": viewport_content,
        "html_lang": html_lang,
        "charset": charset,
        "mixed_content": mixed_content,
        "blocking_scripts": blocking_scripts,
        "schema_types": list(dict.fromkeys(schema_types)),
        "valid_json_ld_count": valid_json_ld_count,
        "schema_errors": schema_errors,
        "clean_text": clean_text[:45000],
        "readability": readability_clean,
        "unigrams": unigrams,
        "bigrams": bigrams,
        "headings": headings[:80],
        "h1_texts": h1_texts,
        "skipped_heading_levels": skipped_levels,
        "total_images": len(imgs),
        "missing_alt_count": len(missing_alt_srcs),
        "missing_alt_srcs": missing_alt_srcs[:15],
        "keyword_checks": kw_checks,
        "internal_links": internal_links,
        "external_links": external_links,
        "outbound_domains": dict(outbound_domains.most_common(25)),
        "nofollow_external": nofollow_external,
        "social_profiles": social_profiles,
        "eeat_signals": eeat_signals,
        "og_tags": og_tags,
        "twitter_tags": twitter_tags,
        "training_eval": {
            "min_word_count": min_words,
            "meets_min_words": readability_clean["word_count"] >= min_words,
            "must_include": must_results,
            "avoid_words": avoid_results,
        },
    }


def fetch_pagespeed_insights(target_url: str, api_key: str) -> dict[str, Any]:
    results: dict[str, Any] = {"mobile": None, "desktop": None, "errors": []}

    def _query(strategy: str) -> tuple[str, dict[str, Any] | None, str | None]:
        params: list[tuple[str, str]] = [
            ("url", target_url),
            ("strategy", strategy),
            ("category", "performance"),
            ("category", "seo"),
            ("category", "accessibility"),
            ("category", "best-practices"),
        ]
        if api_key:
            params.append(("key", api_key))
        try:
            r = requests.get(PSI_ENDPOINT, params=params, timeout=22)
            if r.status_code != 200:
                msg = ""
                try:
                    msg = r.json().get("error", {}).get("message", "")
                except Exception:
                    msg = r.text[:160]
                return strategy, None, f"{strategy.title()} PSI HTTP {r.status_code}: {msg}"
            data = r.json()
            lh = data.get("lighthouseResult", {})
            cats = lh.get("categories", {})
            audits = lh.get("audits", {})

            def _cat_score(key: str) -> int | None:
                s = cats.get(key, {}).get("score")
                return round(s * 100) if isinstance(s, (int, float)) else None

            def _metric(audit_id: str) -> dict[str, Any]:
                a = audits.get(audit_id, {})
                return {"display": a.get("displayValue", "N/A"), "numeric": a.get("numericValue")}

            opportunities = []
            for aid, audit in audits.items():
                details = audit.get("details") or {}
                if details.get("type") == "opportunity":
                    savings_ms = details.get("overallSavingsMs") or 0
                    savings_bytes = details.get("overallSavingsBytes") or 0
                    if savings_ms > 50 or savings_bytes > 10000:
                        opportunities.append(
                            {
                                "id": aid,
                                "title": audit.get("title", aid),
                                "display": audit.get("displayValue", ""),
                                "savings_ms": round(savings_ms),
                                "savings_kb": round(savings_bytes / 1024.0, 1),
                                "description": re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", audit.get("description", "")),
                            }
                        )
            opportunities.sort(key=lambda x: (x["savings_ms"], x["savings_kb"]), reverse=True)

            return (
                strategy,
                {
                    "strategy": strategy,
                    "scores": {
                        "performance": _cat_score("performance"),
                        "seo": _cat_score("seo"),
                        "accessibility": _cat_score("accessibility"),
                        "best_practices": _cat_score("best-practices"),
                    },
                    "cwv": {
                        "LCP": _metric("largest-contentful-paint"),
                        "FCP": _metric("first-contentful-paint"),
                        "CLS": _metric("cumulative-layout-shift"),
                        "TBT": _metric("total-blocking-time"),
                        "Speed Index": _metric("speed-index"),
                    },
                    "opportunities": opportunities[:8],
                },
                None,
            )
        except requests.RequestException as exc:
            return strategy, None, f"{strategy.title()} PSI error: {exc}"

    with ThreadPoolExecutor(max_workers=2) as pool:
        for fut in as_completed([pool.submit(_query, s) for s in ("mobile", "desktop")]):
            strat, payload, err = fut.result()
            if payload:
                results[strat] = payload
            if err:
                results["errors"].append(err)
    return results


def fetch_open_pagerank(domain: str, api_key: str) -> dict[str, Any]:
    if not api_key:
        return {"configured": False, "domain": domain, "page_rank": None, "global_rank": None, "note": "Optional API key not set."}
    try:
        r = requests.get(
            OPEN_PAGERANK_ENDPOINT,
            params={"domains[]": domain},
            headers={"API-OPR": api_key, "User-Agent": USER_AGENT},
            timeout=6,
        )
        if r.status_code == 200:
            items = r.json().get("response") or []
            if items:
                row = items[0]
                return {
                    "configured": True,
                    "domain": domain,
                    "page_rank": row.get("page_rank_decimal"),
                    "global_rank": row.get("rank"),
                    "note": "Live Open PageRank score retrieved.",
                }
        return {"configured": True, "domain": domain, "page_rank": None, "global_rank": None, "note": f"API returned HTTP {r.status_code}"}
    except requests.RequestException as exc:
        return {"configured": True, "domain": domain, "page_rank": None, "global_rank": None, "note": f"Request failed: {exc}"}


def _strip_html_summary(raw_html: str) -> str:
    if not raw_html:
        return ""
    soup = BeautifulSoup(html.unescape(raw_html), "html.parser")
    text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))
    return text[:260] + ("..." if len(text) > 260 else "")


def fetch_google_live_feeds() -> dict[str, Any]:
    blog_items: list[dict[str, str]] = []
    status_items: list[dict[str, str]] = []
    errors: list[str] = []
    headers = {"User-Agent": USER_AGENT}

    for feed_url in GOOGLE_BLOG_RSS_URLS:
        try:
            r = requests.get(feed_url, headers=headers, timeout=8)
            if r.status_code == 200 and r.content.strip():
                root = ET.fromstring(r.content)
                for item in root.findall(".//item")[:8]:
                    title = (item.findtext("title") or "").strip()
                    if title:
                        blog_items.append(
                            {
                                "title": title,
                                "link": (item.findtext("link") or "").strip(),
                                "published": (item.findtext("pubDate") or "").strip(),
                                "summary": _strip_html_summary(item.findtext("description") or ""),
                            }
                        )
                if not blog_items:
                    for entry in root.findall(".//{*}entry")[:8]:
                        title = (entry.findtext("{*}title") or "").strip()
                        link_el = entry.find("{*}link")
                        if title:
                            blog_items.append(
                                {
                                    "title": title,
                                    "link": (link_el.get("href") if link_el is not None else "") or "",
                                    "published": (entry.findtext("{*}updated") or entry.findtext("{*}published") or "").strip(),
                                    "summary": _strip_html_summary(entry.findtext("{*}summary") or entry.findtext("{*}content") or ""),
                                }
                            )
                if blog_items:
                    break
        except Exception as exc:
            errors.append(f"Blog feed error ({feed_url}): {exc}")

    try:
        r = requests.get(GOOGLE_STATUS_ATOM_URL, headers=headers, timeout=8)
        if r.status_code == 200 and r.content.strip():
            root = ET.fromstring(r.content)
            for entry in root.findall(".//{*}entry")[:8]:
                title = (entry.findtext("{*}title") or "").strip()
                link_el = entry.find("{*}link")
                if title:
                    status_items.append(
                        {
                            "title": title,
                            "link": (link_el.get("href") if link_el is not None else "") or "https://status.search.google.com/",
                            "published": (entry.findtext("{*}updated") or entry.findtext("{*}published") or "").strip(),
                            "summary": _strip_html_summary(entry.findtext("{*}content") or entry.findtext("{*}summary") or ""),
                        }
                    )
    except Exception as exc:
        errors.append(f"Status Atom feed error: {exc}")

    return {"blog": blog_items, "status": status_items, "errors": errors, "fetched_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M")}


def build_issues_and_scores(
    primary: dict[str, Any],
    crawled_pages: list[dict[str, Any]],
    robots_info: dict[str, Any],
    sitemap_info: dict[str, Any],
    broken_links: list[dict[str, Any]],
    psi_data: dict[str, Any],
    scoring_weights: dict[str, int] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    idx = 0

    def add_issue(severity: str, category: str, issue: str, evidence: str, rule: str, fix: str, deduction: int = 0) -> int:
        nonlocal idx
        idx += 1
        issues.append({"id": f"iss-{idx}", "severity": severity, "category": category, "issue": issue, "evidence": evidence, "rule": rule, "fix": fix})
        return deduction

    on_page_score = 100
    t_len = primary["title_length"]
    if t_len == 0:
        on_page_score -= add_issue("Critical", "On-Page", "Missing <title> tag", "No <title> element found in HTML.", "Google uses the <title> tag as a primary topical and search snippet headline.", "Add a descriptive 35–60 character <title> in your page settings.", 16)
    elif t_len < 30 or t_len > 65:
        on_page_score -= add_issue("Medium", "On-Page", "Title length outside ideal Google snippet range", f"Current title is {t_len} characters: \"{primary['title']}\".", "Titles under 30 chars lack context; over ~60 chars often truncate.", "Rewrite title to 35–60 characters with the main topic first.", 6)
    else:
        add_issue("Passed", "On-Page", "Title tag length is optimal", f"Title is {t_len} characters.", "Concise 30–65 character titles display cleanly in Search.", "No action needed.")

    md_len = primary["meta_desc_length"]
    if md_len == 0:
        on_page_score -= add_issue("High", "On-Page", "Missing meta description", "No <meta name=\"description\"> tag detected.", "Google often uses the meta description as the clickable search snippet.", "Write a clear 120–155 character summary of the page.", 10)
    elif md_len < 70 or md_len > 165:
        on_page_score -= add_issue("Low", "On-Page", "Meta description length can be tuned", f"Meta description is {md_len} characters.", "Google typically displays ~120–160 chars on desktop and ~110–120 on mobile.", "Adjust to 120–155 characters with a clear user benefit.", 4)
    else:
        add_issue("Passed", "On-Page", "Meta description is well-sized", f"Meta description is {md_len} characters.", "Well-sized meta descriptions reduce awkward snippet truncation.", "No action needed.")

    h1s = primary["h1_texts"]
    if len(h1s) == 0:
        on_page_score -= add_issue("High", "On-Page", "Missing H1 main heading", "0 non-empty <h1> tags found.", "A clear H1 helps users and Google identify the main page subject.", "Add one main <h1> heading at the top of the page.", 12)
    elif len(h1s) > 1:
        on_page_score -= add_issue("Low", "On-Page", "Multiple H1 headings found", f"Found {len(h1s)} H1 headings: {', '.join(h1s[:3])}.", "A single H1 keeps document hierarchy crystal clear.", "Keep one primary H1 and change secondary section titles to H2.", 3)
    else:
        add_issue("Passed", "On-Page", "Single clear H1 heading present", f"H1: \"{h1s[0]}\".", "Single H1 establishes clear topical hierarchy.", "No action needed.")

    if primary["skipped_heading_levels"]:
        on_page_score -= add_issue("Medium", "On-Page", "Skipped heading levels in H1–H6 hierarchy", " | ".join(primary["skipped_heading_levels"][:3]), "Sequential headings (H1 -> H2 -> H3) improve accessibility and Google's structure parsing.", "Fix skipped subheading levels so headings step down one level at a time.", 6)

    wc = primary["readability"]["word_count"]
    min_wc = primary["training_eval"]["min_word_count"]
    if wc < 150:
        on_page_score -= add_issue("High", "On-Page", "Very thin page copy", f"Extracted {wc} visible words (target minimum: {min_wc}).", "Google Helpful Content guidance favors thorough, original detail.", f"Expand visible copy to at least {min_wc} helpful words.", 14)
    elif not primary["training_eval"]["meets_min_words"]:
        on_page_score -= add_issue("Medium", "Training Rule", "Below your trained minimum word count target", f"Page has {wc} words, below target {min_wc}.", "Meeting your niche depth target improves topical coverage.", f"Add {min_wc - wc}+ helpful words covering FAQs or examples.", 7)
    else:
        add_issue("Passed", "On-Page", "Word count meets niche depth target", f"Extracted {wc} visible words (target: {min_wc}+).", "Thorough visible copy provides strong search context.", "No action needed.")

    flesch = primary["readability"]["flesch_score"]
    if wc >= 100 and flesch < 35:
        on_page_score -= add_issue("Low", "On-Page", "Page copy is difficult to read", f"Flesch Reading Ease is {flesch} ({primary['readability']['readability_label']}).", "People-First content should be easy to scan and understand.", "Shorten long sentences and swap jargon for plain words.", 4)

    if primary["total_images"] > 0 and primary["missing_alt_count"] > 0:
        on_page_score -= add_issue("Medium", "On-Page", "Images missing alt attributes", f"{primary['missing_alt_count']} of {primary['total_images']} images lack an alt attribute.", "Google Images and screen readers rely on descriptive alt attributes.", "Add concise descriptive alt text to informative images in your CMS.", min(10, 3 + primary["missing_alt_count"] * 2))
    elif primary["total_images"] > 0:
        add_issue("Passed", "On-Page", "All images have alt attributes", f"Checked {primary['total_images']} images; 0 missing.", "Proper alt text supports Google Images and accessibility.", "No action needed.")

    kwc = primary["keyword_checks"]
    if kwc["provided"]:
        kw = kwc["keyword"]
        placements = {"Title": kwc["in_title"], "Meta Description": kwc["in_meta_desc"], "H1": kwc["in_h1"], "Subheadings": kwc["in_subheadings"], "URL": kwc["in_url"], "First 100 Words": kwc["in_first_100"], "Image Alt": kwc["in_img_alt"]}
        missing_places = [k for k, v in placements.items() if not v]
        if missing_places:
            on_page_score -= add_issue("Medium" if len(missing_places) >= 3 else "Low", "On-Page", f"Target keyword '{kw}' missing from key placements", f"Missing in: {', '.join(missing_places)}. Body count: {kwc['body_count']} ({kwc['density_pct']}%).", "Natural keyword placement in key zones signals topical relevance.", f"Work '{kw}' naturally into the Title, H1, and first 100 words.", min(12, len(missing_places) * 2))
        else:
            add_issue("Passed", "On-Page", f"Target keyword '{kw}' placed across all key zones", f"Found across all 7 key placements ({kwc['body_count']} body mentions).", "Natural keyword alignment reinforces relevance.", "No action needed.")
        if kwc["density_pct"] > 3.5:
            on_page_score -= add_issue("Medium", "On-Page", "Possible keyword stuffing detected", f"'{kw}' appears {kwc['body_count']} times ({kwc['density_pct']}%).", "Google Spam Policies penalize repetitive keyword stuffing.", "Replace repeated exact phrases with natural synonyms.", 6)

    for mr in primary["training_eval"]["must_include"]:
        if not mr["found"]:
            on_page_score -= add_issue("Medium", "Training Rule", f"Missing trained must-include phrase: '{mr['word']}'", f"'{mr['word']}' appeared 0 times in visible copy.", f"Custom Bot Rule: {mr['reason']}", f"Naturally include '{mr['word']}' in your body copy.", 4)
    for ar in primary["training_eval"]["avoid_words"]:
        if ar["found"]:
            on_page_score -= add_issue("Medium", "Training Rule", f"Trained avoid-phrase detected: '{ar['word']}'", f"Found '{ar['word']}' {ar['count']} time(s) in copy.", f"Custom Bot Rule: {ar['reason']}", f"Locate '{ar['word']}' with the highlighter and rewrite.", 4)

    tech_score = 100
    if not primary["eeat_signals"]["https"]:
        tech_score -= add_issue("Critical", "Technical", "Site is not served over HTTPS", f"URL uses insecure HTTP: {primary['url']}", "HTTPS is a confirmed Google ranking signal.", "Install an SSL certificate and redirect HTTP to HTTPS.", 20)
    elif primary["mixed_content"]:
        tech_score -= add_issue("Medium", "Technical", "Mixed HTTP content on HTTPS page", f"{len(primary['mixed_content'])} http:// asset URLs found.", "Mixed content breaks full HTTPS security.", "Update insecure asset links to https://.", 6)
    else:
        add_issue("Passed", "Technical", "HTTPS enabled cleanly", f"Served over HTTPS ({primary['url']}).", "HTTPS protects users and supports Search trust.", "No action needed.")

    if primary["has_noindex"]:
        tech_score -= add_issue("Critical", "Technical", "Page has a 'noindex' directive!", f"Detected noindex: '{primary['robots_directives']}'.", "noindex blocks Google from indexing this page.", "Remove 'noindex' in your SEO plugin or headers if this page should rank.", 30)

    if primary["canonical_count"] == 0:
        tech_score -= add_issue("Medium", "Technical", "Missing canonical tag", "No <link rel=\"canonical\"> found.", "Canonicals prevent duplicate URL confusion.", f"Add self-referencing canonical to {primary['url']}.", 7)
    elif primary["canonical_count"] > 1:
        tech_score -= add_issue("High", "Technical", "Multiple canonical tags detected", f"Found {primary['canonical_count']} canonical tags.", "Conflicting canonicals can be ignored by Google.", "Ensure only one canonical tag is rendered.", 10)
    elif not primary["canonical_matches"]:
        tech_score -= add_issue("Medium", "Technical", "Canonical points to another URL", f"Page is {primary['url']} but canonical is {primary['canonical_url']}.", "Non-self canonicals consolidate ranking signals elsewhere.", "Point canonical to this URL if it should index independently.", 8)
    else:
        add_issue("Passed", "Technical", "Self-referencing canonical tag is valid", f"Matches {primary['canonical_url']}.", "Clean canonicals consolidate ranking signals.", "No action needed.")

    if not primary["has_mobile_viewport"]:
        tech_score -= add_issue("High", "Technical", "Missing mobile viewport meta tag", f"Viewport: '{primary['viewport_content'] or 'missing'}'.", "Google uses mobile-first indexing.", "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.", 12)
    if not primary["html_lang"]:
        tech_score -= add_issue("Low", "Technical", "Missing <html lang> attribute", "<html> tag has no lang attribute.", "Helps browsers and search localization.", "Add lang=\"en\" (or your language) to <html>.", 3)
    if not primary["charset"]:
        tech_score -= add_issue("Low", "Technical", "Missing charset declaration", "No UTF-8 charset meta or header found.", "Ensures text renders reliably.", "Add <meta charset=\"UTF-8\"> in <head>.", 2)
    if not primary["content_encoding"]:
        tech_score -= add_issue("Medium", "Technical", "Compression (Gzip/Brotli) not detected", "Content-Encoding header was empty.", "Compression speeds up transfer and FCP.", "Enable Brotli or Gzip on your server or CDN.", 6)
    if primary["redirect_hops"] > 1:
        tech_score -= add_issue("Medium", "Technical", "Multi-hop redirect chain", f"{primary['redirect_hops']} hops before landing on {primary['url']}.", "Extra hops slow loading and waste crawl budget.", "Redirect directly in a single hop.", 6)
    if not robots_info["exists"]:
        tech_score -= add_issue("Low", "Technical", "No robots.txt file found", f"Checked {robots_info['url']} ({robots_info['status_code']}).", "robots.txt declares crawler rules and sitemap location.", "Add a simple /robots.txt referencing your sitemap.", 4)
    if not sitemap_info["found"] or not sitemap_info["valid_xml"]:
        tech_score -= add_issue("Medium", "Technical", "Missing or invalid XML sitemap", sitemap_info.get("error") or f"Checked {sitemap_info['url']}.", "Sitemaps help Google discover pages faster.", "Generate an XML sitemap and submit it in Search Console.", 7)
    else:
        add_issue("Passed", "Technical", "Valid XML sitemap discovered", f"{sitemap_info['type']} with {sitemap_info['url_count']} URLs.", "Valid sitemaps accelerate discovery.", "No action needed.")

    if primary["schema_errors"]:
        tech_score -= add_issue("High", "Technical", "Invalid JSON-LD structured data", " | ".join(primary["schema_errors"]), "Broken JSON-LD prevents Rich Results.", "Validate and fix JSON syntax in Rich Results Test.", 10)
    elif primary["valid_json_ld_count"] == 0:
        tech_score -= add_issue("Low", "Technical", "No JSON-LD structured data detected", "0 application/ld+json blocks found.", "Schema.org helps Google understand page entities.", "Add Organization, WebSite, or Article JSON-LD schema.", 5)
    else:
        add_issue("Passed", "Technical", "Valid JSON-LD structured data found", f"Types: {', '.join(primary['schema_types']) or 'Schema.org'}.", "Clean JSON-LD supports Rich Results.", "No action needed.")

    actual_broken = [b for b in broken_links if b.get("broken")]
    if actual_broken:
        tech_score -= add_issue("High", "Technical", f"Found {len(actual_broken)} broken link(s)", "; ".join(f"{b['url']} ({b['note']})" for b in actual_broken[:3]), "Broken links hurt user experience and crawl equity.", "Update or remove dead links on the source pages.", min(15, 4 + len(actual_broken) * 3))

    off_page_score = 100
    og, tw = primary["og_tags"], primary["twitter_tags"]
    missing_og = [k for k in ("og:title", "og:description", "og:image") if k not in og]
    if missing_og:
        off_page_score -= add_issue("Medium", "Off-Page", "Incomplete Open Graph tags", f"Missing: {', '.join(missing_og)}.", "Open Graph controls Facebook/LinkedIn/WhatsApp link cards.", "Add og:title, og:description, and a 1200x630 og:image.", len(missing_og) * 8)
    else:
        add_issue("Passed", "Off-Page", "Core Open Graph tags configured", "og:title, og:description, and og:image present.", "Complete OG tags boost social CTR.", "No action needed.")

    missing_tw = [k for k in ("twitter:card", "twitter:title") if k not in tw]
    if missing_tw:
        off_page_score -= add_issue("Low", "Off-Page", "Missing Twitter/X Card tags", f"Missing: {', '.join(missing_tw)}.", "Enables rich link previews on X.", "Add twitter:card=summary_large_image and twitter:title.", 8)
    if not primary["social_profiles"]:
        off_page_score -= add_issue("Low", "Off-Page", "No official social profile links detected", "0 outbound links to LinkedIn, X, YouTube, Instagram, Facebook, or GitHub.", "Official social links reinforce brand entity signals.", "Link your verified social channels in the footer or About page.", 10)

    eeat_missing = [k.replace("_", " ").title() for k, v in primary["eeat_signals"].items() if not v]
    if len(eeat_missing) >= 4:
        off_page_score -= add_issue("Medium", "Off-Page", "Weak E-E-A-T trust link signals", f"Missing: {', '.join(eeat_missing)}.", "Google evaluates About, Contact, Privacy, Terms, and Author details for trust.", "Add clear footer links to About, Contact, Privacy, and Terms pages.", 16)
    elif eeat_missing:
        off_page_score -= add_issue("Low", "Off-Page", "Some E-E-A-T trust signals missing", f"Not detected: {', '.join(eeat_missing)}.", "Transparent trust pages and author attributions strengthen credibility.", "Surface missing trust pages or author schema.", 6)
    else:
        add_issue("Passed", "Off-Page", "Strong E-E-A-T trust signals present", "All core trust link and schema signals detected.", "Aligns with Google E-E-A-T quality guidelines.", "No action needed.")

    mob_perf = ((psi_data.get("mobile") or {}).get("scores") or {}).get("performance")
    desk_perf = ((psi_data.get("desktop") or {}).get("scores") or {}).get("performance")
    if mob_perf is not None and desk_perf is not None:
        perf_score = round(0.65 * mob_perf + 0.35 * desk_perf)
        perf_source = "Google PageSpeed Insights v5 (Mobile & Desktop)"
    elif mob_perf is not None:
        perf_score = mob_perf
        perf_source = "Google PageSpeed Insights v5 (Mobile)"
    elif desk_perf is not None:
        perf_score = desk_perf
        perf_source = "Google PageSpeed Insights v5 (Desktop)"
    else:
        perf_score = 92
        rt = primary["response_time_ms"]
        if rt > 2500:
            perf_score -= 30
        elif rt > 1200:
            perf_score -= 18
        elif rt > 600:
            perf_score -= 8
        if not primary["content_encoding"]:
            perf_score -= 12
        if primary["size_kb"] > 350:
            perf_score -= 12
        elif primary["size_kb"] > 180:
            perf_score -= 5
        if primary["blocking_scripts"] > 3:
            perf_score -= 10
        elif primary["blocking_scripts"] > 0:
            perf_score -= 4
        perf_source = "Deterministic Fallback (Server TTFB, Size & Scripts)"

    if perf_score < 60:
        add_issue("High", "Performance", "Slow page speed / Core Web Vitals risk", f"Score {perf_score}/100 ({perf_source}). TTFB: {primary['response_time_ms']} ms.", "Google Page Experience rewards fast loading on mobile.", "Optimize images to WebP, defer non-critical JS, and enable caching/CDN.", 0)
    elif perf_score < 85:
        add_issue("Medium", "Performance", "Page speed has room for optimization", f"Score {perf_score}/100 ({perf_source}).", "Faster LCP and lower blocking time improve user engagement.", "Check PageSpeed Opportunities in the Technical & Speed tab.", 0)
    else:
        add_issue("Passed", "Performance", "Strong page performance score", f"Score {perf_score}/100 ({perf_source}).", "Fast loading aligns with Google Core Web Vitals.", "No action needed.")

    on_page_score = max(0, min(100, round(on_page_score)))
    tech_score = max(0, min(100, round(tech_score)))
    off_page_score = max(0, min(100, round(off_page_score)))
    perf_score = max(0, min(100, round(perf_score)))
    w = scoring_weights or {"on_page": 30, "technical": 30, "performance": 25, "off_page": 15}
    w_op = max(0, int(w.get("on_page", 30)))
    w_tc = max(0, int(w.get("technical", 30)))
    w_pf = max(0, int(w.get("performance", 25)))
    w_of = max(0, int(w.get("off_page", 15)))
    w_sum = max(1, w_op + w_tc + w_pf + w_of)
    overall = max(
        0,
        min(
            100,
            round((w_op * on_page_score + w_tc * tech_score + w_pf * perf_score + w_of * off_page_score) / w_sum),
        ),
    )

    rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Passed": 4}
    issues.sort(key=lambda x: rank.get(x["severity"], 5))

    return issues, {
        "overall": overall,
        "on_page": on_page_score,
        "technical": tech_score,
        "off_page": off_page_score,
        "performance": perf_score,
        "performance_source": perf_source,
        "weights": {"on_page": w_op, "technical": w_tc, "performance": w_pf, "off_page": w_of},
    }


def run_complete_audit(
    raw_url: str,
    target_keyword: str,
    crawl_limit: int,
    training_rules: dict[str, Any],
    psi_key: str,
    opr_key: str,
    scoring_weights: dict[str, int] | None = None,
) -> dict[str, Any]:
    norm_url, err = normalize_url(raw_url)
    if err or not norm_url:
        raise ValueError(err or "Invalid URL")

    crawl_limit = max(1, min(MAX_CRAWL_PAGES, int(crawl_limit or 1)))
    rules = normalize_training_rules(training_rules)
    parsed = urlparse(norm_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    base_host = (parsed.hostname or "").lower()

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"})

    robots_info = fetch_robots_txt(origin, session)
    if not is_allowed_by_robots(robots_info, norm_url):
        raise PermissionError(f"Polite Audit Stopped: {robots_info['url']} disallows crawling {norm_url}.")

    first_page = polite_fetch_page(norm_url, session)
    if first_page["error"]:
        raise ConnectionError(f"Could not reach {norm_url}: {first_page['error']}")
    if first_page["status_code"] in {403, 429}:
        raise PermissionError(f"Target site returned HTTP {first_page['status_code']} (rate-limited or bot-protected). Never bypassing anti-bot protections.")
    if (first_page["status_code"] or 500) >= 400:
        raise ConnectionError(f"Target URL returned HTTP {first_page['status_code']}.")
    if not first_page["is_html"] or not first_page["html"]:
        raise ValueError(f"Target URL returned '{first_page['content_type']}' instead of HTML.")

    primary = analyze_page_deep(first_page, target_keyword, rules)
    crawled_pages = [
        {
            "requested_url": first_page["requested_url"],
            "final_url": first_page["final_url"],
            "status_code": first_page["status_code"],
            "response_time_ms": first_page["response_time_ms"],
            "redirect_hops": first_page["redirect_hops"],
            "word_count": primary["readability"]["word_count"],
            "title": primary["title"],
            "meta_desc_length": primary["meta_desc_length"],
            "has_noindex": primary["has_noindex"],
            "error": None,
        }
    ]
    all_links = list(primary["internal_links"]) + list(primary["external_links"])

    if crawl_limit > 1:
        visited = {norm_url.rstrip("/"), first_page["final_url"].rstrip("/")}
        queue = deque(il["url"].split("#")[0] for il in primary["internal_links"] if il["url"].split("#")[0].rstrip("/") not in visited)
        delay = min(0.4, robots_info.get("crawl_delay") or 0.15)
        while queue and len(crawled_pages) < crawl_limit:
            next_url = queue.popleft()
            if next_url.rstrip("/") in visited or not is_allowed_by_robots(robots_info, next_url):
                continue
            visited.add(next_url.rstrip("/"))
            time.sleep(delay)
            p_raw = polite_fetch_page(next_url, session)
            row = {
                "requested_url": next_url,
                "final_url": p_raw["final_url"],
                "status_code": p_raw["status_code"],
                "response_time_ms": p_raw["response_time_ms"],
                "redirect_hops": p_raw["redirect_hops"],
                "word_count": 0,
                "title": "",
                "meta_desc_length": 0,
                "has_noindex": False,
                "error": p_raw["error"],
            }
            if p_raw["is_html"] and p_raw["html"] and (p_raw["status_code"] or 500) < 400:
                sub = analyze_page_deep(p_raw, target_keyword, rules)
                row.update({"word_count": sub["readability"]["word_count"], "title": sub["title"], "meta_desc_length": sub["meta_desc_length"], "has_noindex": sub["has_noindex"]})
                all_links.extend(sub["internal_links"])
                all_links.extend(sub["external_links"])
            crawled_pages.append(row)

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_sm = pool.submit(fetch_sitemap_info, origin, robots_info["sitemaps"], session)
        f_lk = pool.submit(check_links_batch, all_links, robots_info)
        f_psi = pool.submit(fetch_pagespeed_insights, primary["url"], psi_key)
        f_opr = pool.submit(fetch_open_pagerank, base_host, opr_key)
        sitemap_info = f_sm.result()
        checked_links = f_lk.result()
        psi_data = f_psi.result()
        opr_data = f_opr.result()

    issues, scores = build_issues_and_scores(primary, crawled_pages, robots_info, sitemap_info, checked_links, psi_data, scoring_weights=scoring_weights)
    # Trim link arrays before sending JSON to browser
    primary_compact = {k: v for k, v in primary.items() if k not in {"internal_links", "external_links"}}

    return {
        "audit_id": f"audit-{int(time.time())}",
        "audited_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_keyword": (target_keyword or "").strip(),
        "crawl_limit": crawl_limit,
        "primary": primary_compact,
        "crawled_pages": crawled_pages,
        "robots": {k: v for k, v in robots_info.items() if k != "parser"},
        "sitemap": sitemap_info,
        "checked_links": checked_links,
        "psi": psi_data,
        "open_pagerank": opr_data,
        "issues": issues,
        "scores": scores,
    }


def call_gemini_seo_coach(api_key: str, audit: dict[str, Any], training_rules: dict[str, Any], question: str, use_grounding: bool = True) -> dict[str, Any]:
    if not GENAI_AVAILABLE:
        return {"ok": False, "text": "", "grounded": False, "sources": [], "note": "google-genai is not installed."}
    if not api_key:
        return {"ok": False, "text": "", "grounded": False, "sources": [], "note": "GEMINI_API_KEY is not configured."}

    primary = audit.get("primary") or {}
    rules = normalize_training_rules(training_rules)
    issues_brief = [f"- [{i['severity']}] ({i['category']}) {i['issue']} | Evidence: {i['evidence']}" for i in audit.get("issues", []) if i.get("severity") != "Passed"][:20]
    kb_notes = [f"- {k['title']}: {k['note']}" for k in rules.get("knowledge_base", [])]
    headings_summary = " | ".join(f"{h['level']}: {h['text']}" for h in primary.get("headings", [])[:25])

    ctx = f"""
TARGET URL: {primary.get('url')}
TARGET KEYWORD: {audit.get('target_keyword') or '(none)'}
SCORES: Overall={audit.get('scores', {}).get('overall')}/100, On-Page={audit.get('scores', {}).get('on_page')}, Technical={audit.get('scores', {}).get('technical')}, Off-Page={audit.get('scores', {}).get('off_page')}, Performance={audit.get('scores', {}).get('performance')}
TITLE ({primary.get('title_length')} chars): {primary.get('title') or '(missing)'}
META DESC ({primary.get('meta_desc_length')} chars): {primary.get('meta_description') or '(missing)'}
WORD COUNT: {primary.get('readability', {}).get('word_count')} | FLESCH: {primary.get('readability', {}).get('flesch_score')}
HEADINGS: {headings_summary or '(none)'}
TRAINING NICHE: {rules.get('niche')} | MIN WORDS: {rules.get('min_word_count')}
CUSTOM INSTRUCTIONS: {rules.get('custom_instructions')}
KNOWLEDGE BASE: {chr(10).join(kb_notes) if kb_notes else 'None'}
ISSUES: {chr(10).join(issues_brief) if issues_brief else 'None'}
EXTRACTED VISIBLE PAGE COPY (READ WORD BY WORD):
\"\"\"
{(primary.get('clean_text') or '')[:12000]}
\"\"\"
USER REQUEST: {question}
""".strip()

    system_rule = (
        "You are a helpful Google SEO Coach for non-coders. Read the extracted page copy word by word and inspect the metrics. "
        "For EVERY suggestion you give, clearly state all 4 parts: "
        "1) **Issue**, 2) **Exact Evidence from the Page**, 3) **Valid Google SEO Rule / Reason**, 4) **Beginner-Friendly Fix Steps**."
    )

    client = genai.Client(api_key=api_key)

    def _sources(resp: Any) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        try:
            cands = getattr(resp, "candidates", None) or []
            if cands:
                gm = getattr(cands[0], "grounding_metadata", None)
                for ch in getattr(gm, "grounding_chunks", None) or []:
                    web = getattr(ch, "web", None)
                    if web and getattr(web, "uri", None):
                        out.append({"title": getattr(web, "title", "") or web.uri, "uri": web.uri})
        except Exception:
            pass
        return out

    if use_grounding:
        try:
            resp = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=ctx,
                config=genai_types.GenerateContentConfig(
                    system_instruction=system_rule,
                    tools=[genai_types.Tool(google_search=genai_types.GoogleSearch())],
                    temperature=0.25,
                ),
            )
            return {"ok": True, "text": resp.text or "", "grounded": True, "sources": _sources(resp), "note": "Gemini 2.5 Flash + Google Search Grounding"}
        except Exception as g_exc:
            try:
                resp = client.models.generate_content(
                    model="gemini-2.5-flash",
                    contents=ctx,
                    config=genai_types.GenerateContentConfig(system_instruction=system_rule, temperature=0.25),
                )
                return {"ok": True, "text": resp.text or "", "grounded": False, "sources": [], "note": f"Fallback to Gemini 2.5 Flash ({str(g_exc)[:80]})"}
            except Exception as exc:
                return {"ok": False, "text": "", "grounded": False, "sources": [], "note": f"Gemini API error: {exc}"}

    try:
        resp = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=ctx,
            config=genai_types.GenerateContentConfig(system_instruction=system_rule, temperature=0.25),
        )
        return {"ok": True, "text": resp.text or "", "grounded": False, "sources": [], "note": "Gemini 2.5 Flash"}
    except Exception as exc:
        return {"ok": False, "text": "", "grounded": False, "sources": [], "note": f"Gemini API error: {exc}"}
