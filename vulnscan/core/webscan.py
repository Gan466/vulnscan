"""
Web application checks. Everything here is a safe, non-destructive GET/HEAD
request to publicly-served paths - no payload injection, no auth bruteforce,
no exploit attempts. This finds misconfigurations and outdated/fingerprintable
software, which then feeds into cve_lookup for known-CVE matching.
"""
from __future__ import annotations

import ssl
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests

from .fingerprint import fingerprint_http_headers, Fingerprint

# Security headers we check for presence/misconfiguration.
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

# Common paths that, if exposed, leak sensitive info. Read-only GETs only.
SENSITIVE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/.git/config",
    "/wp-config.php.bak",
    "/.aws/credentials",
    "/server-status",
    "/actuator/env",
    "/.well-known/security.txt",
    "/robots.txt",
    "/backup.zip",
    "/config.php.bak",
]


@dataclass
class WebFinding:
    category: str
    severity: str  # info/low/medium/high
    detail: str


@dataclass
class WebScanResult:
    url: str
    status_code: Optional[int] = None
    headers: dict = field(default_factory=dict)
    fingerprints: list[Fingerprint] = field(default_factory=list)
    findings: list[WebFinding] = field(default_factory=list)
    tls: Optional[dict] = None
    exposed_paths: list[str] = field(default_factory=list)


def _check_tls_cert(hostname: str, port: int = 443, timeout: float = 5.0) -> Optional[dict]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                not_after = cert.get("notAfter")
                expiry = None
                days_left = None
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_left = (expiry - datetime.now(timezone.utc)).days
                return {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_after": not_after,
                    "days_until_expiry": days_left,
                    "tls_version": tls_sock.version(),
                }
    except Exception as e:
        return {"error": str(e)}


def scan_url(
    url: str,
    timeout: float = 8.0,
    check_paths: bool = True,
    extra_patterns: Optional[list] = None,
    plugin_registry=None,
) -> WebScanResult:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    result = WebScanResult(url=url)
    session = requests.Session()
    session.headers["User-Agent"] = "vulnscan/0.1 (authorized-security-assessment)"

    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True, verify=False)
        result.status_code = resp.status_code
        result.headers = dict(resp.headers)
        result.fingerprints = fingerprint_http_headers(result.headers, extra_patterns)
    except requests.RequestException as e:
        result.findings.append(WebFinding("connection", "info", f"Request failed: {e}"))
        return result

    # Missing security headers
    for header in SECURITY_HEADERS:
        if header not in result.headers:
            result.findings.append(
                WebFinding("header", "low", f"Missing security header: {header}")
            )

    # Cookie flags
    for cookie in session.cookies:
        flags = []
        if not cookie.secure:
            flags.append("Secure")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            flags.append("HttpOnly")
        if flags:
            result.findings.append(
                WebFinding(
                    "cookie", "medium",
                    f"Cookie '{cookie.name}' missing flag(s): {', '.join(flags)}"
                )
            )

    # Server/tech fingerprints -> potential CVE leads
    for fp in result.fingerprints:
        result.findings.append(
            WebFinding(
                "fingerprint", "info",
                f"Detected {fp.product}" + (f" version {fp.version}" if fp.version else " (version unknown)")
            )
        )

    # Plugin-supplied custom web checks
    if plugin_registry is not None:
        from . import plugins as _plugins
        for pf in _plugins.run_web_checks(plugin_registry, session, url, resp):
            result.findings.append(
                WebFinding(
                    pf.get("category", "plugin"),
                    pf.get("severity", "info"),
                    pf.get("detail", ""),
                )
            )

    # TLS cert check for https
    parsed = urlparse(url)
    if parsed.scheme == "https":
        tls_info = _check_tls_cert(parsed.hostname, parsed.port or 443, timeout)
        result.tls = tls_info
        if tls_info and "error" not in tls_info:
            if tls_info.get("days_until_expiry") is not None and tls_info["days_until_expiry"] < 14:
                result.findings.append(
                    WebFinding("tls", "high", f"TLS cert expires in {tls_info['days_until_expiry']} days")
                )
            if tls_info.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
                result.findings.append(
                    WebFinding("tls", "high", f"Outdated TLS version negotiated: {tls_info['tls_version']}")
                )

    # Sensitive path checks (safe GETs only)
    if check_paths:
        for path in SENSITIVE_PATHS:
            try:
                r = session.get(urljoin(url, path), timeout=timeout, verify=False)
                if r.status_code == 200 and len(r.content) > 0:
                    result.exposed_paths.append(path)
                    sev = "high" if path not in ("/robots.txt", "/.well-known/security.txt") else "info"
                    result.findings.append(
                        WebFinding("exposure", sev, f"Accessible path returned 200: {path}")
                    )
            except requests.RequestException:
                continue

    return result
