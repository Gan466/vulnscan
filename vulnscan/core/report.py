"""Formats scan results as text, JSON, or a simple HTML report."""
from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any


def _to_serializable(obj: Any) -> Any:
    if is_dataclass(obj):
        return {k: _to_serializable(v) for k, v in asdict(obj).items()}
    if isinstance(obj, list):
        return [_to_serializable(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _to_serializable(v) for k, v in obj.items()}
    return obj


def to_json(results: dict) -> str:
    return json.dumps(_to_serializable(results), indent=2, default=str)


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEVERITY_COLOR = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}
RESET = "\033[0m"


def to_text(results: dict) -> str:
    lines = []
    lines.append(f"vulnscan report - {datetime.now(timezone.utc).isoformat()}")
    lines.append("=" * 60)

    for host_result in results.get("network", []):
        host = host_result["host"]
        open_ports = [p for p in host_result["ports"] if p["open"]]
        lines.append(f"\n[Network] {host} - {len(open_ports)} open port(s)")
        for p in open_ports:
            svc = p.get("service_guess") or "unknown"
            line = f"  {p['port']:>6}/tcp  {svc}"
            if p.get("banner"):
                line += f"  banner: {p['banner'][:80]!r}"
            lines.append(line)
            for fp in p.get("fingerprints", []):
                lines.append(f"           -> fingerprint: {fp['product']} {fp.get('version') or ''}")
            for cve in p.get("cves", []):
                sev = (cve.get("severity") or "info").lower()
                color = SEVERITY_COLOR.get(sev, "")
                lines.append(
                    f"           -> {color}{cve['cve_id']} "
                    f"(CVSS {cve.get('cvss_score', '?')}, {sev}){RESET}: {cve['summary'][:100]}"
                )

    for web_result in results.get("web", []):
        lines.append(f"\n[Web] {web_result['url']} - HTTP {web_result.get('status_code')}")
        findings = sorted(
            web_result.get("findings", []),
            key=lambda f: SEVERITY_ORDER.get(f["severity"], 9),
        )
        for finding in findings:
            sev = finding["severity"]
            color = SEVERITY_COLOR.get(sev, "")
            lines.append(f"  [{color}{sev.upper()}{RESET}] {finding['category']}: {finding['detail']}")

    total_high = sum(
        1 for w in results.get("web", []) for f in w.get("findings", []) if f["severity"] == "high"
    )
    total_cves = sum(
        len(p.get("cves", [])) for h in results.get("network", []) for p in h["ports"]
    )
    lines.append("\n" + "=" * 60)
    lines.append(f"Summary: {total_high} high-severity web finding(s), {total_cves} CVE lead(s) from network scan")
    return "\n".join(lines)


def to_html(results: dict) -> str:
    body = to_text(results)
    # strip ANSI color codes for HTML
    import re
    clean = re.sub(r"\033\[\d+m", "", body)
    html_escaped = clean.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>vulnscan report</title>
<style>
body {{ font-family: ui-monospace, monospace; background:#111; color:#eee; padding:2rem; white-space:pre-wrap; }}
</style></head>
<body>{html_escaped}</body></html>"""


def _iter_events(results: dict):
    """Flattens network + web results into a single stream of finding dicts,
    each with a common shape suitable for CSV rows / SIEM events."""
    scan_time = datetime.now(timezone.utc).isoformat()

    for host_result in results.get("network", []):
        host = host_result["host"]
        for p in host_result["ports"]:
            if not p.get("open"):
                continue
            for fp in p.get("fingerprints", []):
                yield {
                    "scan_time": scan_time,
                    "source_type": "network",
                    "target": host,
                    "port": p["port"],
                    "category": "fingerprint",
                    "severity": "info",
                    "detail": f"{fp['product']} {fp.get('version') or ''}".strip(),
                    "cve_id": "",
                    "cvss_score": "",
                }
            for cve in p.get("cves", []):
                yield {
                    "scan_time": scan_time,
                    "source_type": "network",
                    "target": host,
                    "port": p["port"],
                    "category": "cve",
                    "severity": (cve.get("severity") or "info").lower(),
                    "detail": cve.get("summary", ""),
                    "cve_id": cve.get("cve_id", ""),
                    "cvss_score": cve.get("cvss_score", ""),
                }

    for web_result in results.get("web", []):
        url = web_result["url"]
        for f in web_result.get("findings", []):
            yield {
                "scan_time": scan_time,
                "source_type": "web",
                "target": url,
                "port": "",
                "category": f.get("category", ""),
                "severity": f.get("severity", "info"),
                "detail": f.get("detail", ""),
                "cve_id": "",
                "cvss_score": "",
            }


CSV_FIELDS = [
    "scan_time", "source_type", "target", "port",
    "category", "severity", "detail", "cve_id", "cvss_score",
]


def to_csv(results: dict) -> str:
    import csv
    import io

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for event in _iter_events(results):
        writer.writerow(event)
    return buf.getvalue()


def send_splunk_hec(results: dict, hec_url: str, hec_token: str, verify: bool = True,
                     source: str = "vulnscan") -> dict:
    """POSTs each finding as a Splunk HTTP Event Collector event.

    hec_url should be the full endpoint, e.g. https://splunk.example.com:8088/services/collector/event
    Returns a summary dict: {"sent": n, "failed": n, "errors": [...]}.
    """
    import requests

    headers = {"Authorization": f"Splunk {hec_token}"}
    sent, failed, errors = 0, 0, []

    for event in _iter_events(results):
        payload = {
            "time": datetime.now(timezone.utc).timestamp(),
            "source": source,
            "sourcetype": "_json",
            "event": event,
        }
        try:
            resp = requests.post(hec_url, headers=headers, json=payload, verify=verify, timeout=10)
            if resp.status_code == 200:
                sent += 1
            else:
                failed += 1
                errors.append(f"HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as e:
            failed += 1
            errors.append(str(e))

    return {"sent": sent, "failed": failed, "errors": errors[:10]}


def send_syslog(results: dict, host: str, port: int = 514, protocol: str = "udp",
                 app_name: str = "vulnscan") -> dict:
    """Sends each finding as an RFC5424-ish syslog message.

    Severity is mapped to a syslog severity level (high->3/error,
    medium->4/warning, low->5/notice, info->6/informational), facility
    fixed at 'local0' (16).
    """
    import socket as _socket

    sev_map = {"high": 3, "medium": 4, "low": 5, "info": 6}
    sent, failed = 0, 0

    if protocol == "tcp":
        sock = _socket.create_connection((host, port), timeout=5)
    else:
        sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)

    try:
        for event in _iter_events(results):
            sev = sev_map.get(event["severity"], 6)
            pri = 16 * 8 + sev  # facility local0=16
            ts = event["scan_time"]
            msg = (
                f"<{pri}>1 {ts} {event['target']} {app_name} - - - "
                f"[{event['source_type']}] category={event['category']} "
                f"severity={event['severity']} port={event['port']} "
                f"cve={event['cve_id']} detail=\"{event['detail']}\""
            )
            data = msg.encode("utf-8")
            try:
                if protocol == "tcp":
                    sock.sendall(data + b"\n")
                else:
                    sock.sendto(data, (host, port))
                sent += 1
            except Exception:
                failed += 1
    finally:
        sock.close()

    return {"sent": sent, "failed": failed}
