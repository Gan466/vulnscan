"""
Lightweight TCP connect-scan + banner grabber.

Design notes:
- Uses plain TCP connect() (no raw sockets / SYN scanning) so it needs no
  elevated privileges and behaves like a normal client connection.
- Concurrency via a ThreadPoolExecutor, capped and configurable so it
  doesn't hammer a target.
- This module only *observes* what a service says about itself
  (banners, headers). It does not send exploit payloads.
"""
from __future__ import annotations

import json
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
with open(DATA_DIR / "common_ports.json") as f:
    COMMON_PORTS = {int(k): v for k, v in json.load(f).items()}

DEFAULT_PORTS = sorted(COMMON_PORTS.keys())

# Simple probes to elicit a banner from services that don't speak first.
_PROBES = {
    "http": b"HEAD / HTTP/1.0\r\nHost: %HOST%\r\nConnection: close\r\n\r\n",
    "https": b"HEAD / HTTP/1.0\r\nHost: %HOST%\r\nConnection: close\r\n\r\n",
}


@dataclass
class PortResult:
    host: str
    port: int
    open: bool
    service_guess: Optional[str] = None
    banner: str = ""
    tls: bool = False
    tls_info: dict = field(default_factory=dict)


def _try_tls_banner(host: str, port: int, timeout: float) -> Optional[tuple[str, dict]]:
    """Attempt a TLS handshake and grab cert info + any banner."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                info = {
                    "tls_version": tls_sock.version(),
                    "cipher": tls_sock.cipher()[0] if tls_sock.cipher() else None,
                }
                try:
                    probe = _PROBES["https"].replace(b"%HOST%", host.encode())
                    tls_sock.sendall(probe)
                    tls_sock.settimeout(timeout)
                    data = tls_sock.recv(4096)
                    banner = data.decode(errors="replace")
                except Exception:
                    banner = ""
                return banner, info
    except Exception:
        return None


def _grab_banner(host: str, port: int, timeout: float) -> tuple[str, bool, dict]:
    """Try a plaintext connect first; fall back to TLS if that fails outright."""
    service_hint = COMMON_PORTS.get(port, "")
    if "https" in service_hint:
        probe_key = "https"
    elif "http" in service_hint:
        probe_key = "http"
    else:
        probe_key = service_hint

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if probe_key in _PROBES:
                probe = _PROBES[probe_key].replace(b"%HOST%", host.encode())
                sock.sendall(probe)
            try:
                data = sock.recv(4096)
                banner = data.decode(errors="replace")
            except socket.timeout:
                banner = ""
            if banner:
                return banner, False, {}
    except Exception:
        pass

    tls_result = _try_tls_banner(host, port, timeout)
    if tls_result:
        banner, info = tls_result
        return banner, True, info

    return "", False, {}


def scan_port(host: str, port: int, timeout: float = 1.5, grab_banner: bool = True) -> PortResult:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            is_open = True
    except Exception:
        return PortResult(host=host, port=port, open=False)

    result = PortResult(
        host=host,
        port=port,
        open=True,
        service_guess=COMMON_PORTS.get(port),
    )

    if grab_banner:
        banner, tls, tls_info = _grab_banner(host, port, timeout)
        result.banner = banner.strip()
        result.tls = tls
        result.tls_info = tls_info

    return result


def scan_host(
    host: str,
    ports: Optional[list[int]] = None,
    timeout: float = 1.5,
    max_workers: int = 50,
    grab_banner: bool = True,
) -> list[PortResult]:
    ports = ports or DEFAULT_PORTS
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(scan_port, host, p, timeout, grab_banner): p for p in ports
        }
        for fut in as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda r: r.port)
    return results
