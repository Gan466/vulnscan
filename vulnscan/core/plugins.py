"""
Plugin system for custom checks.

A plugin is a plain .py file dropped into a plugins directory. It must
expose a module-level `register()` function returning a dict with any of:

  {
    "fingerprints": [(product_name, compiled_regex), ...],
    "web_check": callable(session, url, response) -> list[dict],
    "network_check": callable(port_result_dict) -> list[dict],
  }

- `fingerprints` entries get merged into banner/header fingerprinting
  (same shape as the built-in _PATTERNS list in fingerprint.py).
- `web_check(session, url, response)` runs after the built-in web checks
  for every scanned URL. `response` is the requests.Response from the
  initial GET. Must return a list of dicts shaped like
  {"category": str, "severity": "info"|"low"|"medium"|"high", "detail": str}.
- `network_check(port_result)` runs per open port. `port_result` is a dict
  with keys: host, port, open, service_guess, banner, tls, tls_info.
  Must return a list of dicts shaped like a CVE entry or a generic finding
  ({"cve_id": ..., "summary": ..., "cvss_score": ..., "severity": ..., ...}
  works fine even for non-CVE findings - just use a descriptive cve_id like
  "CUSTOM-DEFAULT-CREDS").

Plugins are loaded read-only, sandbox-free - they run with the same
privileges as vulnscan itself, so only load plugins you trust/wrote.
"""
from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional


@dataclass
class PluginRegistry:
    fingerprints: list = field(default_factory=list)
    web_checks: list[Callable] = field(default_factory=list)
    network_checks: list[Callable] = field(default_factory=list)
    loaded: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def load_plugins(plugins_dir: Optional[str]) -> PluginRegistry:
    registry = PluginRegistry()
    if not plugins_dir:
        return registry

    plugin_path = Path(plugins_dir)
    if not plugin_path.exists():
        registry.errors.append(f"Plugin directory not found: {plugins_dir}")
        return registry

    for file in sorted(plugin_path.glob("*.py")):
        if file.name.startswith("_"):
            continue
        module_name = f"vulnscan_plugin_{file.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, file)
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)

            if not hasattr(module, "register"):
                registry.errors.append(f"{file.name}: no register() function, skipped")
                continue

            data = module.register() or {}
            registry.fingerprints.extend(data.get("fingerprints", []))
            if data.get("web_check"):
                registry.web_checks.append(data["web_check"])
            if data.get("network_check"):
                registry.network_checks.append(data["network_check"])
            registry.loaded.append(file.name)
        except Exception as e:
            registry.errors.append(f"{file.name}: failed to load ({e})")

    return registry


def run_web_checks(registry: PluginRegistry, session, url: str, response) -> list[dict]:
    findings = []
    for check in registry.web_checks:
        try:
            result = check(session, url, response) or []
            findings.extend(result)
        except Exception as e:
            findings.append({"category": "plugin_error", "severity": "info", "detail": str(e)})
    return findings


def run_network_checks(registry: PluginRegistry, port_result: dict) -> list[dict]:
    findings = []
    for check in registry.network_checks:
        try:
            result = check(port_result) or []
            findings.extend(result)
        except Exception as e:
            findings.append({"cve_id": "PLUGIN_ERROR", "summary": str(e), "cvss_score": None, "severity": "info"})
    return findings
