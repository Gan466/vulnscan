"""
CVE lookup for a (product, version) pair using the public NVD REST API
(https://services.nvd.nist.gov). No API key required for light use, but
NVD rate-limits unauthenticated clients (~5 req / 30s) so results are
cached to disk and requests are throttled.

This module only performs read-only lookups against a public vulnerability
database - it does not test whether a target is actually exploitable.
Treat CVE-DB hits as leads to verify manually, not confirmed findings.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import requests

CACHE_DIR = Path.home() / ".vulnscan_cache"
CACHE_DIR.mkdir(exist_ok=True)
CACHE_FILE = CACHE_DIR / "cve_cache.json"

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_MIN_REQUEST_INTERVAL = 6.5  # seconds, stays under the unauthenticated rate limit
_last_request_time = 0.0


@dataclass
class CVEHit:
    cve_id: str
    summary: str
    cvss_score: Optional[float]
    severity: Optional[str]
    published: Optional[str]
    references: list[str] = field(default_factory=list)


def _load_cache() -> dict:
    if CACHE_FILE.exists():
        try:
            return json.loads(CACHE_FILE.read_text())
        except Exception:
            return {}
    return {}


def _save_cache(cache: dict) -> None:
    try:
        CACHE_FILE.write_text(json.dumps(cache, indent=2))
    except Exception:
        pass


def _throttle():
    global _last_request_time
    elapsed = time.time() - _last_request_time
    if elapsed < _MIN_REQUEST_INTERVAL:
        time.sleep(_MIN_REQUEST_INTERVAL - elapsed)
    _last_request_time = time.time()


def _extract_hits(cve_items: list) -> list[CVEHit]:
    hits = []
    for item in cve_items:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "unknown")
        descriptions = cve.get("descriptions", [])
        summary = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            descriptions[0]["value"] if descriptions else "",
        )
        metrics = cve.get("metrics", {})
        score = None
        severity = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss_data = metrics[key][0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity = metrics[key][0].get("baseSeverity") or cvss_data.get("baseSeverity")
                break
        refs = [r.get("url") for r in cve.get("references", []) if r.get("url")]
        hits.append(
            CVEHit(
                cve_id=cve_id,
                summary=summary[:400],
                cvss_score=score,
                severity=severity,
                published=cve.get("published"),
                references=refs[:3],
            )
        )
    return hits


def lookup(product: str, version: Optional[str] = None, max_results: int = 10) -> list[CVEHit]:
    """Keyword-search NVD for a product (+ optional version) and return CVE hits.

    Results are a starting point for manual triage, not confirmed vulns -
    keyword search over-matches, so always cross-check CPE/version ranges
    before reporting a finding as valid.
    """
    query = f"{product} {version}".strip() if version else product
    cache = _load_cache()
    if query in cache:
        cached = cache[query]
        return [CVEHit(**c) for c in cached]

    params = {"keywordSearch": query, "resultsPerPage": max_results}
    try:
        _throttle()
        resp = requests.get(NVD_BASE, params=params, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return [
            CVEHit(
                cve_id="LOOKUP_ERROR",
                summary=f"CVE lookup failed for '{query}': {e}",
                cvss_score=None,
                severity=None,
                published=None,
            )
        ]

    hits = _extract_hits(data.get("vulnerabilities", []))
    cache[query] = [h.__dict__ for h in hits]
    _save_cache(cache)
    return hits
