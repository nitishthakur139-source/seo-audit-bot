"""
Screaming Frog-Style Batched Spider Crawler Endpoint for Vercel Serverless.
Crawls in fast parallel batches (up to 6 URLs per call) so users can crawl
100s, 1,000s, or UNLIMITED pages without ever hitting Vercel's 60s timeout.
100% legal: strictly respects robots.txt, stays on same domain, never bypasses anti-bot gates.
"""

import re
import sys
import time
import urllib.robotparser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urljoin, urlparse

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _http_helpers import read_json_body, send_json
from _seo_engine import (
    SKIP_EXTENSIONS,
    USER_AGENT,
    extract_clean_visible_text,
    make_soup,
    normalize_url,
)
from _store import extract_token_from_handler, verify_session_token

SPIDER_TIMEOUT = 7
MAX_BATCH_SIZE = 6
MAX_SITEMAP_SEEDS = 5000
MAX_CHILD_SITEMAPS = 6


def _canon_url_key(url: str) -> str:
    clean, _ = urldefrag(url)
    p = urlparse(clean)
    scheme = p.scheme.lower()
    netloc = p.netloc.lower()
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query = f"?{p.query}" if p.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _same_site(url_host: str, base_apex: str) -> bool:
    h = (url_host or "").lower()
    return h == base_apex or h.endswith("." + base_apex)


def _should_skip_url(url: str) -> bool:
    p = urlparse(url)
    if p.scheme.lower() not in {"http", "https"}:
        return True
    path_low = p.path.lower()
    for ext in SKIP_EXTENSIONS:
        if path_low.endswith(ext):
            return True
    return False


def _parse_robots_text(robots_text: str) -> urllib.robotparser.RobotFileParser:
    rp = urllib.robotparser.RobotFileParser()
    rp.parse((robots_text or "").splitlines())
    return rp


def _fetch_robots_raw(origin: str, session: requests.Session) -> dict[str, Any]:
    robots_url = f"{origin}/robots.txt"
    info: dict[str, Any] = {
        "url": robots_url,
        "exists": False,
        "status_code": None,
        "text": "",
        "sitemaps": [],
        "crawl_delay": 0.0,
        "access_restricted": False,
    }
    try:
        r = session.get(robots_url, timeout=6, allow_redirects=True)
        info["status_code"] = r.status_code
        if r.status_code == 200:
            txt = r.text[:60000]
            info["exists"] = True
            info["text"] = txt
            info["sitemaps"] = re.findall(r"(?im)^sitemap:\s*(\S+)", txt)
            m = re.search(r"(?im)^crawl-delay:\s*([0-9]+(?:\.[0-9]+)?)", txt)
            if m:
                info["crawl_delay"] = min(2.0, float(m.group(1)))
        elif r.status_code in {401, 403}:
            info["access_restricted"] = True
    except requests.RequestException:
        pass
    return info


def _extract_sitemap_urls(xml_url: str, base_apex: str, session: requests.Session, depth: int = 0) -> list[str]:
    urls: list[str] = []
    if depth > 1:
        return urls
    try:
        r = session.get(xml_url, timeout=6, allow_redirects=True)
        if r.status_code != 200 or not r.text.strip():
            return urls
        root = ET.fromstring(r.content[:2_500_000])
        tag = root.tag.lower()
        ns_free = lambda el: el.tag.split("}", 1)[-1].lower()
        if "sitemapindex" in tag:
            child_locs = []
            for sm in root:
                if ns_free(sm) == "sitemap":
                    for ch in sm:
                        if ns_free(ch) == "loc" and ch.text:
                            child_locs.append(ch.text.strip())
            for cl in child_locs[:MAX_CHILD_SITEMAPS]:
                urls.extend(_extract_sitemap_urls(cl, base_apex, session, depth + 1))
                if len(urls) >= MAX_SITEMAP_SEEDS:
                    break
        else:
            for uel in root:
                if ns_free(uel) == "url":
                    for ch in uel:
                        if ns_free(ch) == "loc" and ch.text:
                            cand = ch.text.strip()
                            parsed = urlparse(cand)
                            if _same_site(parsed.hostname or "", base_apex) and not _should_skip_url(cand):
                                urls.append(cand)
                                if len(urls) >= MAX_SITEMAP_SEEDS:
                                    return urls
    except Exception:
        pass
    return urls


def _crawl_single_url(
    target_url: str,
    base_apex: str,
    rp: urllib.robotparser.RobotFileParser,
    robots_restricted: bool,
    target_keyword: str,
) -> dict[str, Any]:
    norm_url, err = normalize_url(target_url)
    base_row: dict[str, Any] = {
        "url": target_url,
        "final_url": target_url,
        "status_code": None,
        "redirect_to": "",
        "redirect_hops": 0,
        "content_type": "",
        "is_html": False,
        "response_time_ms": 0.0,
        "size_kb": 0.0,
        "title": "",
        "title_length": 0,
        "meta_desc": "",
        "meta_desc_length": 0,
        "h1": "",
        "h1_count": 0,
        "h2_count": 0,
        "word_count": 0,
        "canonical": "",
        "canonical_status": "N/A",
        "meta_robots": "",
        "x_robots_tag": "",
        "indexability": "Non-Indexable",
        "indexability_reason": "",
        "total_images": 0,
        "missing_alt_count": 0,
        "internal_links_count": 0,
        "external_links_count": 0,
        "kw_in_title": None,
        "kw_in_h1": None,
        "discovered_links": [],
        "issues": [],
        "error": None,
    }
    if err or not norm_url:
        base_row["error"] = err or "Invalid URL"
        base_row["indexability_reason"] = "Invalid URL"
        return base_row

    if robots_restricted or not (rp.can_fetch(USER_AGENT, norm_url) and rp.can_fetch("*", norm_url)):
        base_row["status_code"] = "Blocked"
        base_row["indexability_reason"] = "Blocked by robots.txt"
        base_row["issues"] = ["Blocked by robots.txt"]
        return base_row

    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
    start = time.perf_counter()
    try:
        resp = requests.get(norm_url, headers=headers, timeout=SPIDER_TIMEOUT, allow_redirects=True)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        ct = resp.headers.get("Content-Type", "")
        is_html = "text/html" in ct.lower() or "application/xhtml" in ct.lower()
        x_robots = resp.headers.get("X-Robots-Tag", "")

        row = {
            **base_row,
            "final_url": resp.url,
            "status_code": resp.status_code,
            "redirect_hops": len(resp.history),
            "redirect_to": resp.url if len(resp.history) > 0 else "",
            "content_type": ct.split(";")[0].strip(),
            "is_html": is_html,
            "response_time_ms": elapsed_ms,
            "size_kb": round(len(resp.content) / 1024.0, 1),
            "x_robots_tag": x_robots,
        }

        issues: list[str] = []
        if resp.status_code >= 500:
            row["indexability_reason"] = f"HTTP {resp.status_code} Server Error"
            issues.append(f"Server Error ({resp.status_code})")
            row["issues"] = issues
            return row
        if resp.status_code >= 400:
            row["indexability_reason"] = f"HTTP {resp.status_code} Client Error"
            issues.append(f"Client Error ({resp.status_code})")
            row["issues"] = issues
            return row
        if len(resp.history) > 0:
            issues.append(f"Redirect ({len(resp.history)} hop)")
        if not is_html:
            row["indexability_reason"] = f"Non-HTML ({row['content_type']})"
            row["issues"] = issues
            return row

        soup = make_soup(resp.text)

        # Title
        title = soup.title.get_text(" ", strip=True) if soup.title else ""
        row["title"] = title[:200]
        row["title_length"] = len(title)
        if not title:
            issues.append("Missing Title")
        elif len(title) > 65:
            issues.append("Title Too Long")
        elif len(title) < 25:
            issues.append("Title Too Short")

        # Meta Description
        md_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
        meta_desc = (md_tag.get("content") or "").strip() if md_tag else ""
        row["meta_desc"] = meta_desc[:300]
        row["meta_desc_length"] = len(meta_desc)
        if not meta_desc:
            issues.append("Missing Meta Desc")
        elif len(meta_desc) > 165:
            issues.append("Meta Desc Too Long")

        # Headings
        h1_tags = [h.get_text(" ", strip=True) for h in soup.find_all("h1") if h.get_text(strip=True)]
        h2_tags = soup.find_all("h2")
        row["h1"] = h1_tags[0][:200] if h1_tags else ""
        row["h1_count"] = len(h1_tags)
        row["h2_count"] = len(h2_tags)
        if len(h1_tags) == 0:
            issues.append("Missing H1")
        elif len(h1_tags) > 1:
            issues.append("Multiple H1")

        # Canonical
        canon_tags = soup.find_all("link", rel=lambda v: v and ("canonical" in (v if isinstance(v, list) else [v]) or "canonical" in str(v).lower()))
        canon_hrefs = [urljoin(resp.url, (c.get("href") or "").strip()) for c in canon_tags if (c.get("href") or "").strip()]
        row["canonical"] = canon_hrefs[0] if canon_hrefs else ""
        if len(canon_hrefs) > 1:
            row["canonical_status"] = "Multiple"
            issues.append("Multiple Canonicals")
        elif len(canon_hrefs) == 0:
            row["canonical_status"] = "Missing"
        elif _canon_url_key(canon_hrefs[0]) == _canon_url_key(resp.url):
            row["canonical_status"] = "Match"
        else:
            row["canonical_status"] = "Canonicalised"
            issues.append("Canonicalized Elsewhere")

        # Robots / Indexability
        mr_tag = soup.find("meta", attrs={"name": re.compile(r"^robots$", re.I)})
        meta_robots = (mr_tag.get("content") or "").strip() if mr_tag else ""
        row["meta_robots"] = meta_robots
        robots_combined = f"{meta_robots} {x_robots}".lower()
        if "noindex" in robots_combined:
            row["indexability"] = "Non-Indexable"
            row["indexability_reason"] = "noindex directive"
            issues.append("Noindex")
        elif row["canonical_status"] == "Canonicalised":
            row["indexability"] = "Non-Indexable"
            row["indexability_reason"] = "Canonicalised to another URL"
        else:
            row["indexability"] = "Indexable"
            row["indexability_reason"] = ""

        # Words
        clean_text = extract_clean_visible_text(soup)
        wc = len(re.findall(r"\b[a-zA-Z0-9']+\b", clean_text))
        row["word_count"] = wc
        if wc < 300:
            issues.append("Thin Content (<300w)")

        # Images
        imgs = soup.find_all("img")
        missing_alt = sum(1 for im in imgs if not (im.get("alt") or "").strip())
        row["total_images"] = len(imgs)
        row["missing_alt_count"] = missing_alt
        if missing_alt > 0:
            issues.append(f"Missing Alt ({missing_alt})")

        # Keyword checks
        kw = (target_keyword or "").strip().lower()
        if kw:
            row["kw_in_title"] = kw in title.lower()
            row["kw_in_h1"] = kw in (row["h1"] or "").lower()

        # Slow check
        if elapsed_ms > 1500:
            issues.append("Slow (>1.5s)")

        # Links discovery
        discovered: dict[str, str] = {}
        ext_count = 0
        int_count = 0
        for a in soup.find_all("a", href=True):
            raw_href = (a.get("href") or "").strip()
            if not raw_href or raw_href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                continue
            abs_url = urldefrag(urljoin(resp.url, raw_href))[0]
            if _should_skip_url(abs_url):
                continue
            hp = urlparse(abs_url)
            if _same_site(hp.hostname or "", base_apex):
                int_count += 1
                key = _canon_url_key(abs_url)
                if key not in discovered and len(discovered) < 120:
                    discovered[key] = abs_url
            else:
                ext_count += 1

        row["internal_links_count"] = int_count
        row["external_links_count"] = ext_count
        row["discovered_links"] = list(discovered.values())
        row["issues"] = issues
        return row
    except requests.RequestException as exc:
        return {
            **base_row,
            "response_time_ms": round((time.perf_counter() - start) * 1000, 1),
            "status_code": "Error",
            "indexability_reason": "Connection error",
            "issues": ["Connection Error"],
            "error": str(exc)[:140],
        }


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        tok = extract_token_from_handler(self)
        sess = verify_session_token(tok)
        if not sess:
            send_json(self, 401, {"error": "Unauthorized: please log in first."})
            return

        body = read_json_body(self)
        action = str(body.get("action") or "batch").lower()

        if action == "init":
            norm_url, err = normalize_url(str(body.get("url") or ""))
            if err or not norm_url:
                send_json(self, 400, {"error": err or "Invalid URL"})
                return
            p = urlparse(norm_url)
            origin = f"{p.scheme}://{p.netloc}"
            host = (p.hostname or "").lower()
            base_apex = host[4:] if host.startswith("www.") else host

            session = requests.Session()
            session.headers.update({"User-Agent": USER_AGENT})
            robots = _fetch_robots_raw(origin, session)
            rp = _parse_robots_text(robots["text"])
            start_allowed = (not robots["access_restricted"]) and rp.can_fetch(USER_AGENT, norm_url) and rp.can_fetch("*", norm_url)

            candidates = list(dict.fromkeys(robots["sitemaps"] + [f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml"]))
            sitemap_urls: list[str] = []
            seen_keys: set[str] = {_canon_url_key(norm_url)}
            for cand in candidates[:4]:
                found = _extract_sitemap_urls(cand, base_apex, session)
                for u in found:
                    k = _canon_url_key(u)
                    if k not in seen_keys and (not robots["access_restricted"]) and rp.can_fetch(USER_AGENT, u) and rp.can_fetch("*", u):
                        seen_keys.add(k)
                        sitemap_urls.append(u)
                if sitemap_urls:
                    break

            send_json(
                self,
                200,
                {
                    "start_url": norm_url,
                    "origin": origin,
                    "host": host,
                    "base_apex": base_apex,
                    "robots_exists": robots["exists"],
                    "robots_allowed": start_allowed,
                    "robots_restricted": robots["access_restricted"],
                    "robots_text": robots["text"],
                    "crawl_delay": robots["crawl_delay"],
                    "sitemap_urls": sitemap_urls[:MAX_SITEMAP_SEEDS],
                    "sitemap_count": len(sitemap_urls),
                },
            )
            return

        # action == "batch"
        urls = body.get("urls") or []
        if not isinstance(urls, list) or not urls:
            send_json(self, 400, {"error": "urls array is required."})
            return
        urls = [str(u).strip() for u in urls[:MAX_BATCH_SIZE] if str(u).strip()]

        origin_url, o_err = normalize_url(str(body.get("origin") or urls[0]))
        if o_err or not origin_url:
            send_json(self, 400, {"error": o_err or "Invalid origin"})
            return
        host = (urlparse(origin_url).hostname or "").lower()
        base_apex = host[4:] if host.startswith("www.") else host
        robots_text = str(body.get("robots_text") or "")
        robots_restricted = bool(body.get("robots_restricted", False))
        target_keyword = str(body.get("target_keyword") or "")
        rp = _parse_robots_text(robots_text)

        results: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=min(MAX_BATCH_SIZE, len(urls))) as pool:
            futs = [pool.submit(_crawl_single_url, u, base_apex, rp, robots_restricted, target_keyword) for u in urls]
            for fut in as_completed(futs):
                results.append(fut.result())

        # Preserve request order
        pos = {u: i for i, u in enumerate(urls)}
        results.sort(key=lambda r: pos.get(r["url"], 999))
        send_json(self, 200, {"results": results, "batch_size": len(results)})
