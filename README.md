# vulnscan

A CLI vulnerability scanner for **authorized** purple/red-team assessments.
Combines network-service fingerprinting, web-app misconfiguration checks, and
known-CVE lookups (via the public NVD API) into one tool.

License: MIT (see [LICENSE](LICENSE)). CI runs a compile check, flake8
error-only lint, and a smoke test against a local HTTP server on every
push/PR — see `.github/workflows/ci.yml`.

⚠️ **Only run this against systems you own or have explicit written
authorization to test.** Unauthorized scanning may be illegal under laws like
the CFAA (US) or Computer Misuse Act (UK). This tool does no exploitation —
it fingerprints and flags — but scanning itself can still be a violation
without authorization.

## What it does

- **Network scan** (`vulnscan network`): threaded TCP connect-scan over
  common ports, banner grabbing (plaintext + TLS fallback), regex-based
  fingerprinting of service banners (OpenSSH, Apache, nginx, IIS, MySQL,
  Redis, etc.), and CVE lookups against NVD by product/version. Pass a
  CIDR block instead of a single host (e.g. `10.0.0.0/24`) to scan a range
  — a fast liveness sweep filters to responsive hosts first.
- **Web scan** (`vulnscan web`): HTTP header analysis (missing
  HSTS/CSP/X-Frame-Options/etc.), cookie flag checks (Secure/HttpOnly),
  TLS certificate expiry/version checks, safe GETs against commonly
  exposed sensitive paths (`.git/HEAD`, `.env`, `server-status`, etc.),
  and Server/X-Powered-By fingerprinting feeding into CVE lookup.
- **Target scan** (`vulnscan target`): runs both against one host/URL.
- **Plugins**: drop a `.py` file with a `register()` function into a
  directory and pass `--plugins-dir`, to add custom banner-fingerprint
  regexes, web checks, or network checks without touching core code.
- **Export**: `--format csv` for spreadsheets, `--splunk-hec-url` /
  `--splunk-hec-token` to push findings straight into Splunk, or
  `--syslog-host` to forward findings as RFC5424-ish syslog messages.

## What it deliberately does NOT do

- No exploit payloads, no RCE/SQLi/XSS proof-of-concept firing, no
  credential brute-forcing, no raw-socket/SYN scanning.
- CVE-lookup hits are **leads for manual triage**, not confirmed findings —
  keyword search over-matches. Always verify before reporting.

## Install

```bash
cd vulnscan
pip install -e .
# or without installing:
pip install -r requirements.txt
python -m vulnscan.cli --help
```

## Usage

```bash
# Network scan of common ports with banner grab + CVE lookup
vulnscan network 10.0.0.5 --ports 22,80,443,3306

# Scan a wide range, skip CVE lookups (faster, no NVD API calls)
vulnscan network 10.0.0.5 --ports 1-1024 --no-cve --workers 100

# Scan a whole subnet - liveness sweep first, then full scan on responders
vulnscan network 10.0.0.0/24 --ports 22,80,443 --max-hosts 512

# Skip the liveness sweep and scan every address in the range directly
vulnscan network 10.0.0.0/28 --no-discover

# Web app scan
vulnscan web https://staging.example.com

# Web scan, skip the sensitive-path probing
vulnscan web https://staging.example.com --no-paths

# Full target scan (network + web), write JSON report
vulnscan target example.com --format json --out report.json

# HTML report you can open in a browser
vulnscan target example.com --format html --out report.html

# CSV for a spreadsheet
vulnscan target example.com --format csv --out report.csv

# Load custom checks from a plugins directory
vulnscan target example.com --plugins-dir ./my_plugins

# Push findings to Splunk HEC and to a syslog collector at the same time
vulnscan network 10.0.0.0/24 \
  --splunk-hec-url https://splunk.internal:8088/services/collector/event \
  --splunk-hec-token $SPLUNK_TOKEN \
  --syslog-host siem.internal --syslog-port 514 --syslog-proto udp
```

## Architecture

```
vulnscan/
  cli.py                 # argparse CLI, orchestrates scans, formats output
  core/
    portscan.py           # threaded TCP connect scan + banner grab
    rangescan.py           # CIDR expansion, liveness sweep, multi-host scan
    fingerprint.py         # banner/header regex -> (product, version)
    cve_lookup.py           # NVD API lookup with disk cache + rate limiting
    webscan.py            # HTTP header/cookie/TLS/path checks
    plugins.py             # plugin loader + hook runners
    report.py             # text / JSON / HTML / CSV formatting + Splunk/syslog export
  plugins_examples/
    example_plugin.py     # sample plugin: fingerprint + web_check + network_check
  data/common_ports.json  # port -> service name map
```

## Notes on the CVE lookup

- Uses the public NVD API (no key needed for light use), throttled to stay
  under the unauthenticated rate limit (~5 req/30s) and cached to
  `~/.vulnscan_cache/cve_cache.json` so repeat scans don't re-hit the API.
- For heavier use, get a free NVD API key and extend `cve_lookup.py` to pass
  it in the request headers (raises the rate limit significantly) — or swap
  in OSV.dev for ecosystem-specific packages.

## Writing a plugin

A plugin is a `.py` file exposing a `register()` function. See
`plugins_examples/example_plugin.py` for a full working example covering
all three hook types. Minimal skeleton:

```python
import re

def register():
    return {
        "fingerprints": [("my-product", re.compile(r"MyProduct/([\d.]+)"))],
        "web_check": lambda session, url, response: [],
        "network_check": lambda port_result: [],
    }
```

Run with: `vulnscan target example.com --plugins-dir /path/to/plugins/`

## Extending it further

- Add more sensitive paths to `webscan.py` `SENSITIVE_PATHS`.
- Swap `cve_lookup.py` to hit an internal CVE mirror if you're scanning
  air-gapped environments.
- `report.py`'s `_iter_events()` is the single place that flattens results
  for CSV/Splunk/syslog — extend it once and all three exports pick it up.
