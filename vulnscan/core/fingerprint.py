"""
Turns raw banners / HTTP headers into structured (product, version) guesses.

Purely pattern-matching against well-known, publicly documented banner
formats (SSH version strings, HTTP Server headers, etc.) - no active
exploitation, just parsing what the service volunteers about itself.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

_PATTERNS: list[tuple[str, re.Pattern]] = [
    # SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"
    ("openssh", re.compile(r"SSH-[\d.]+-OpenSSH[_/]([\d.]+p?\d*)", re.I)),
    # HTTP Server header style banners
    ("apache", re.compile(r"Apache(?:/([\d.]+))?", re.I)),
    ("nginx", re.compile(r"nginx(?:/([\d.]+))?", re.I)),
    ("iis", re.compile(r"Microsoft-IIS(?:/([\d.]+))?", re.I)),
    ("openssl", re.compile(r"OpenSSL/([\d.\w]+)", re.I)),
    ("php", re.compile(r"PHP/([\d.]+)", re.I)),
    # Mail
    ("exim", re.compile(r"Exim ([\d.]+)", re.I)),
    ("postfix", re.compile(r"Postfix", re.I)),
    # Databases
    ("mysql", re.compile(r"(\d+\.\d+\.\d+)-MariaDB|mysql_native_password", re.I)),
    ("redis", re.compile(r"redis_version:([\d.]+)", re.I)),
    # FTP
    ("vsftpd", re.compile(r"vsFTPd ([\d.]+)", re.I)),
    ("proftpd", re.compile(r"ProFTPD ([\d.]+)", re.I)),
    # Misc network gear / generic
    ("dropbear", re.compile(r"SSH-[\d.]+-dropbear[_/]([\d.]+)", re.I)),
]


@dataclass
class Fingerprint:
    product: str
    version: Optional[str]
    raw_match: str
    confidence: str = "medium"  # low/medium/high


def fingerprint_banner(banner: str, extra_patterns: Optional[list] = None) -> list[Fingerprint]:
    if not banner:
        return []
    hits: list[Fingerprint] = []
    patterns = _PATTERNS + (extra_patterns or [])
    for product, pattern in patterns:
        m = pattern.search(banner)
        if m:
            version = m.group(1) if m.groups() and m.group(1) else None
            hits.append(
                Fingerprint(
                    product=product,
                    version=version,
                    raw_match=m.group(0),
                    confidence="high" if version else "low",
                )
            )
    return hits


def fingerprint_http_headers(headers: dict, extra_patterns: Optional[list] = None) -> list[Fingerprint]:
    hits: list[Fingerprint] = []
    server = headers.get("Server") or headers.get("server")
    if server:
        hits.extend(fingerprint_banner(server, extra_patterns))
    powered_by = headers.get("X-Powered-By") or headers.get("x-powered-by")
    if powered_by:
        hits.extend(fingerprint_banner(powered_by, extra_patterns))
    return hits
