#!/usr/bin/env python3
"""
vulnscan - CLI vulnerability scanner for authorized security assessments.

Usage:
  vulnscan network <host> [--ports 22,80,443] [--no-banner] [--no-cve]
  vulnscan web <url> [--no-paths]
  vulnscan target <host_or_url> [--out report.json] [--format text|json|html]

IMPORTANT: Only run this against systems you own or are explicitly
authorized to test. Unauthorized scanning may be illegal.
"""
from __future__ import annotations

import argparse
import sys
import urllib3
from pathlib import Path

from .core import portscan, fingerprint, cve_lookup, webscan, report, rangescan, plugins

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _parse_ports(spec: str | None) -> list[int] | None:
    if not spec:
        return None
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports


def run_network_scan(host: str, ports=None, grab_banner=True, do_cve=True, max_workers=50,
                      plugin_registry=None):
    port_results = portscan.scan_host(host, ports=ports, grab_banner=grab_banner, max_workers=max_workers)
    extra_patterns = plugin_registry.fingerprints if plugin_registry else None
    enriched = []
    for pr in port_results:
        entry = {
            "port": pr.port,
            "open": pr.open,
            "service_guess": pr.service_guess,
            "banner": pr.banner,
            "tls": pr.tls,
            "fingerprints": [],
            "cves": [],
        }
        if pr.open and pr.banner:
            fps = fingerprint.fingerprint_banner(pr.banner, extra_patterns)
            entry["fingerprints"] = [fp.__dict__ for fp in fps]
            if do_cve:
                for fp in fps:
                    hits = cve_lookup.lookup(fp.product, fp.version)
                    entry["cves"].extend([h.__dict__ for h in hits])
        if pr.open and plugin_registry:
            plugin_hits = plugins.run_network_checks(plugin_registry, {
                "host": host, "port": pr.port, "open": pr.open,
                "service_guess": pr.service_guess, "banner": pr.banner,
                "tls": pr.tls, "tls_info": pr.tls_info,
            })
            entry["cves"].extend(plugin_hits)
        enriched.append(entry)
    return {"host": host, "ports": enriched}


def run_range_scan(cidr: str, ports=None, discover=True, max_hosts=1024, host_workers=20,
                    do_cve=True, plugin_registry=None):
    raw_results = rangescan.scan_range(cidr, ports=ports, discover=discover,
                                        max_hosts=max_hosts, host_workers=host_workers)
    extra_patterns = plugin_registry.fingerprints if plugin_registry else None
    out = []
    for host_entry in raw_results:
        host = host_entry["host"]
        enriched = []
        for pr in host_entry["ports"]:
            entry = {
                "port": pr.port,
                "open": pr.open,
                "service_guess": pr.service_guess,
                "banner": pr.banner,
                "tls": pr.tls,
                "fingerprints": [],
                "cves": [],
            }
            if pr.open and pr.banner:
                fps = fingerprint.fingerprint_banner(pr.banner, extra_patterns)
                entry["fingerprints"] = [fp.__dict__ for fp in fps]
                if do_cve:
                    for fp in fps:
                        hits = cve_lookup.lookup(fp.product, fp.version)
                        entry["cves"].extend([h.__dict__ for h in hits])
            if pr.open and plugin_registry:
                plugin_hits = plugins.run_network_checks(plugin_registry, {
                    "host": host, "port": pr.port, "open": pr.open,
                    "service_guess": pr.service_guess, "banner": pr.banner,
                    "tls": pr.tls, "tls_info": pr.tls_info,
                })
                entry["cves"].extend(plugin_hits)
            enriched.append(entry)
        out.append({"host": host, "ports": enriched})
    return out


def run_web_scan(url: str, check_paths=True, do_cve=True, plugin_registry=None):
    extra_patterns = plugin_registry.fingerprints if plugin_registry else None
    result = webscan.scan_url(url, check_paths=check_paths, extra_patterns=extra_patterns,
                               plugin_registry=plugin_registry)
    result_dict = {
        "url": result.url,
        "status_code": result.status_code,
        "headers": result.headers,
        "fingerprints": [fp.__dict__ for fp in result.fingerprints],
        "findings": [f.__dict__ for f in result.findings],
        "tls": result.tls,
        "exposed_paths": result.exposed_paths,
        "cves": [],
    }
    if do_cve:
        for fp in result.fingerprints:
            hits = cve_lookup.lookup(fp.product, fp.version)
            result_dict["cves"].extend([h.__dict__ for h in hits])
            for h in hits:
                sev = (h.severity or "info").lower()
                result_dict["findings"].append(
                    {"category": "cve", "severity": sev if sev in ("high", "medium", "low") else "info",
                     "detail": f"{h.cve_id}: {h.summary[:120]}"}
                )
    return result_dict


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vulnscan",
        description="CLI vulnerability scanner (network + web) for authorized assessments.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    net = sub.add_parser("network", help="Scan a host (or CIDR range) TCP ports + fingerprint + CVE lookup")
    net.add_argument("host", help="Single host, or a CIDR block like 10.0.0.0/24")
    net.add_argument("--ports", help="Comma/range list, e.g. 22,80,443 or 1-1024")
    net.add_argument("--no-banner", action="store_true", help="Skip banner grabbing")
    net.add_argument("--no-cve", action="store_true", help="Skip CVE lookups")
    net.add_argument("--workers", type=int, default=50)
    net.add_argument("--no-discover", action="store_true",
                      help="(CIDR only) skip the liveness sweep and scan every host in the range")
    net.add_argument("--max-hosts", type=int, default=1024, help="(CIDR only) safety cap on range size")
    net.add_argument("--host-workers", type=int, default=20, help="(CIDR only) hosts scanned concurrently")

    web = sub.add_parser("web", help="Scan a web app: headers, TLS, exposed paths, CVE leads")
    web.add_argument("url")
    web.add_argument("--no-paths", action="store_true", help="Skip sensitive-path checks")
    web.add_argument("--no-cve", action="store_true")

    tgt = sub.add_parser("target", help="Run both network + web scans against one target")
    tgt.add_argument("target")
    tgt.add_argument("--ports", help="Comma/range list for the network portion")

    for sp in (net, web, tgt):
        sp.add_argument("--out", help="Write report to this file instead of stdout")
        sp.add_argument("--format", choices=["text", "json", "html", "csv"], default="text")
        sp.add_argument("--plugins-dir", help="Directory of custom check plugins (see core/plugins.py)")
        sp.add_argument("--splunk-hec-url", help="Send findings to this Splunk HEC endpoint")
        sp.add_argument("--splunk-hec-token", help="Splunk HEC auth token")
        sp.add_argument("--syslog-host", help="Send findings to this syslog host")
        sp.add_argument("--syslog-port", type=int, default=514)
        sp.add_argument("--syslog-proto", choices=["udp", "tcp"], default="udp")

    return p


def _is_cidr(s: str) -> bool:
    import ipaddress
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    plugin_registry = plugins.load_plugins(getattr(args, "plugins_dir", None))
    if plugin_registry.loaded:
        print(f"[plugins] loaded: {', '.join(plugin_registry.loaded)}", file=sys.stderr)
    for err in plugin_registry.errors:
        print(f"[plugins] {err}", file=sys.stderr)

    results = {"network": [], "web": []}

    if args.command == "network":
        ports = _parse_ports(args.ports)
        if _is_cidr(args.host):
            results["network"] = run_range_scan(
                args.host, ports=ports, discover=not args.no_discover,
                max_hosts=args.max_hosts, host_workers=args.host_workers,
                do_cve=not args.no_cve, plugin_registry=plugin_registry,
            )
        else:
            results["network"].append(
                run_network_scan(args.host, ports=ports, grab_banner=not args.no_banner,
                                  do_cve=not args.no_cve, max_workers=args.workers,
                                  plugin_registry=plugin_registry)
            )
    elif args.command == "web":
        results["web"].append(
            run_web_scan(args.url, check_paths=not args.no_paths, do_cve=not args.no_cve,
                         plugin_registry=plugin_registry)
        )
    elif args.command == "target":
        host_for_net = args.target.split("://")[-1].split("/")[0]
        ports = _parse_ports(args.ports)
        results["network"].append(
            run_network_scan(host_for_net, ports=ports, plugin_registry=plugin_registry)
        )
        url = args.target if args.target.startswith(("http://", "https://")) else f"https://{args.target}"
        results["web"].append(run_web_scan(url, plugin_registry=plugin_registry))

    formatters = {"text": report.to_text, "json": report.to_json, "html": report.to_html,
                  "csv": report.to_csv}
    output = formatters[args.format](results)

    if args.out:
        Path(args.out).write_text(output)
        print(f"Report written to {args.out}")
    else:
        print(output)

    if getattr(args, "splunk_hec_url", None):
        if not args.splunk_hec_token:
            print("[splunk] --splunk-hec-token is required with --splunk-hec-url", file=sys.stderr)
        else:
            summary = report.send_splunk_hec(results, args.splunk_hec_url, args.splunk_hec_token)
            print(f"[splunk] sent={summary['sent']} failed={summary['failed']}", file=sys.stderr)
            for e in summary["errors"]:
                print(f"[splunk] error: {e}", file=sys.stderr)

    if getattr(args, "syslog_host", None):
        summary = report.send_syslog(results, args.syslog_host, args.syslog_port, args.syslog_proto)
        print(f"[syslog] sent={summary['sent']} failed={summary['failed']}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
