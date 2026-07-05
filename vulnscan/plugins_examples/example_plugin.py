"""
Example vulnscan plugin.

Drop files like this into a directory and pass it via --plugins-dir.
This one demonstrates all three hook types. Delete/replace whichever
you don't need.
"""
import re


def _check_missing_cors_headers(session, url, response):
    """Custom web_check: flag wide-open CORS."""
    findings = []
    acao = response.headers.get("Access-Control-Allow-Origin")
    if acao == "*":
        findings.append({
            "category": "cors",
            "severity": "medium",
            "detail": "Access-Control-Allow-Origin: * (wide-open CORS)",
        })
    return findings


def _check_default_redis_port(port_result):
    """Custom network_check: flag Redis exposed without obvious auth prompt."""
    findings = []
    if port_result.get("service_guess") == "redis" and port_result.get("open"):
        if "NOAUTH" not in port_result.get("banner", ""):
            findings.append({
                "cve_id": "CUSTOM-REDIS-EXPOSED",
                "summary": "Redis port open; banner doesn't show a NOAUTH prompt - verify auth is enabled",
                "cvss_score": None,
                "severity": "medium",
                "published": None,
                "references": [],
            })
    return findings


def register():
    return {
        "fingerprints": [
            # (product_name, compiled_regex) - merged into built-in fingerprinting
            ("custom-app", re.compile(r"X-Custom-App/([\d.]+)", re.I)),
        ],
        "web_check": _check_missing_cors_headers,
        "network_check": _check_default_redis_port,
    }
