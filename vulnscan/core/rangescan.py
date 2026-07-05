"""
Scans a CIDR block: expands it, optionally does a fast liveness sweep
(plain TCP connect probes on a handful of common ports - no ICMP/raw
sockets, so no elevated privileges needed), then runs the normal
portscan.scan_host against every host that responded.

Safety rails: expand_cidr() caps the number of hosts unless the caller
raises the limit explicitly, so a fat-fingered /8 doesn't launch 16M scans.
"""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from . import portscan

DEFAULT_DISCOVERY_PORTS = (80, 443, 22, 445, 3389)


def expand_cidr(cidr: str, max_hosts: int = 1024) -> list[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 1:
        hosts = [str(ip) for ip in net.hosts()]
    else:
        hosts = [str(net.network_address)]
    if len(hosts) > max_hosts:
        raise ValueError(
            f"{cidr} expands to {len(hosts)} hosts, which exceeds the safety cap "
            f"of {max_hosts}. Narrow the range or pass a higher --max-hosts."
        )
    return hosts


def _host_sort_key(host: str):
    try:
        return (0, ipaddress.ip_address(host).packed)
    except ValueError:
        return (1, host.encode())


def discover_alive(
    hosts: list[str],
    probe_ports=DEFAULT_DISCOVERY_PORTS,
    timeout: float = 0.7,
    max_workers: int = 200,
) -> list[str]:
    """Fast liveness sweep: a host is 'alive' if any probe port connects."""
    alive: set[str] = set()

    def probe(host: str) -> Optional[str]:
        for port in probe_ports:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return host
            except Exception:
                continue
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(probe, h) for h in hosts]
        for fut in as_completed(futures):
            result = fut.result()
            if result:
                alive.add(result)

    return sorted(alive, key=_host_sort_key)


def scan_range(
    cidr: str,
    ports: Optional[list[int]] = None,
    discover: bool = True,
    max_hosts: int = 1024,
    host_workers: int = 20,
    discovery_timeout: float = 0.7,
    **scan_kwargs,
) -> list[dict]:
    """Returns a list of {"host": ..., "ports": [PortResult...]} dicts."""
    hosts = expand_cidr(cidr, max_hosts=max_hosts)

    if discover:
        hosts = discover_alive(hosts, timeout=discovery_timeout)

    results = []
    with ThreadPoolExecutor(max_workers=host_workers) as pool:
        futures = {
            pool.submit(portscan.scan_host, h, ports=ports, **scan_kwargs): h
            for h in hosts
        }
        for fut in as_completed(futures):
            host = futures[fut]
            try:
                port_results = fut.result()
            except Exception:
                port_results = []
            results.append({"host": host, "ports": port_results})

    results.sort(key=lambda r: _host_sort_key(r["host"]))
    return results
