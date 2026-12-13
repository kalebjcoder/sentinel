#!/usr/bin/env python3
"""
SENTINEL v0 — Blaine's recon agent.

What it does (recon ONLY, no exploitation):
  1. Resolves the target to an IP address.
  2. Checks a list of common ports (threaded, so it's fast).
  3. Grabs HTTP headers and pulls out tech hints (server, powered-by).
  4. Writes a findings report you can actually read.

What it NEVER does:
  - No exploiting, no login attempts, no password guessing.
  - No directory brute-forcing, no payloads, no denial-of-service.
  - No scanning anything you are not authorized to test.

Usage:
  python3 sentinel.py --target example.com --authorized
  python3 sentinel.py --target https://example.com --authorized
  python3 sentinel.py --target scanme.nmap.org --authorized   (public practice host)

The --authorized flag is required on every run. It means: "I own this
target, or I have explicit permission to test it." Without it, the
script prints the rule and exits. That flag is what keeps this a
career instead of a charge.

Runs on plain Python 3, no installs needed — Mac, or Termux on the V40.
"""

import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

VERSION = "0.1.0"

# Common ports + what usually lives there. Recon only — no exploitation.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
}

RULE = """
SENTINEL RULE — read this before every run:
  Only scan targets you own or have explicit permission to test.
  Recon on someone else's system without permission is not "practice"
  — it is the thing that turns a career into a charge.

  Re-run with --authorized to confirm you are authorized for this target.
"""


def parse_target(raw):
    """Accept a hostname, IP, or full URL. Return (host, use_https)."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Could not read a hostname from: {raw}")
    use_https = parsed.scheme == "https"
    return host, use_https


def resolve(host):
    """Return (primary IP, all IPs) or raise."""
    _name, _aliases, ips = socket.gethostbyname_ex(host)
    return ips[0], ips


def check_port(args):
    host, port, timeout = args
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return port, True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return port, False
    finally:
        sock.close()


def scan_ports(host, ports, timeout=1.0, workers=16):
    """Threaded port check. Returns a sorted list of open ports."""
    jobs = [(host, p, timeout) for p in ports]
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for port, is_open in pool.map(check_port, jobs):
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def grab_headers(host, use_https):
    """Fetch the homepage and return its headers (or the error we hit)."""
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}/"
    req = Request(url, headers={"User-Agent": "Sentinel-v0 recon (authorized scan)"})
    try:
        with urlopen(req, timeout=5) as resp:
            return dict(resp.headers), resp.status, None
    except HTTPError as e:
        # An error page still has headers — those are useful recon too.
        return dict(e.headers), e.code, f"HTTP {e.code}"
    except URLError as e:
        return {}, None, f"Could not reach it: {e.reason}"
    except Exception as e:  # noqa: BLE001 — recon must not crash on odd hosts
        return {}, None, f"Error: {e}"


def tech_hints(headers):
    """Pull the interesting tech clues out of a header set."""
    hints = []
    for key in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        if key in headers:
            hints.append(f"{key}: {headers[key]}")
    return hints


def build_report(target, host, ips, open_ports, headers, status, note):
    """Markdown report — the thing you actually read."""
    lines = []
    lines.append(f"# Sentinel v0 report — {target}")
    lines.append("")
    lines.append(f"_Recon only. Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}._")
    lines.append("")
    lines.append("## Target")
    lines.append(f"- Host: `{host}`")
    lines.append(f"- Resolved IP: `{ips[0]}`" + (f" (also: {', '.join(ips[1:])})" if len(ips) > 1 else ""))
    lines.append("")
    lines.append("## Open ports")
    if open_ports:
        for p in open_ports:
            lines.append(f"- **{p}** — {COMMON_PORTS.get(p, 'unknown service')}")
    else:
        lines.append("- None of the common ports answered.")
    lines.append("")
    lines.append("## Web headers")
    if status is not None:
        lines.append(f"- HTTP status: {status}")
    if note:
        lines.append(f"- Note: {note}")
    interesting = {k: v for k, v in headers.items() if k.lower() in
                   ("server", "x-powered-by", "content-type", "set-cookie",
                    "strict-transport-security", "content-security-policy",
                    "x-frame-options")}
    if interesting:
        for k, v in interesting.items():
            lines.append(f"- {k}: `{v}`")
    else:
        lines.append("- No useful headers grabbed.")
    lines.append("")
    hints = tech_hints(headers)
    lines.append("## Tech hints")
    if hints:
        for h in hints:
            lines.append(f"- {h}")
    else:
        lines.append("- Nothing obvious in the headers.")
    lines.append("")
    lines.append("## What to look at next")
    if 22 in open_ports:
        lines.append("- SSH is open — check whether it allows password login or keys only.")
    if 80 in open_ports and 443 not in open_ports:
        lines.append("- HTTP is open but HTTPS is not — traffic here is unencrypted.")
    if 443 in open_ports:
        lines.append("- HTTPS is open — check the certificate (issuer, expiry) next.")
    if not open_ports:
        lines.append("- Nothing answered — the host may be down, firewalled, or filtered.")
    lines.append("- Remember: recon is step one. Any deeper testing needs the same authorization.")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sentinel v0 — recon agent (authorized targets only).")
    parser.add_argument("--target", required=True, help="Hostname, IP, or URL to recon.")
    parser.add_argument("--authorized", action="store_true",
                        help="REQUIRED. Confirms you own this target or have permission to test it.")
    parser.add_argument("--ports", default=None,
                        help="Comma-separated ports to check (default: common list).")
    parser.add_argument("--out", default=None, help="Report file path (default: reports/<host>-<date>.md).")
    args = parser.parse_args(argv)

    if not args.authorized:
        print(RULE)
        return 2

    try:
        host, use_https = parse_target(args.target)
    except ValueError as e:
        print(f"Error: {e}")
        return 2

    print(f"[sentinel v0] Target: {host}")

    try:
        primary_ip, ips = resolve(host)
        print(f"[sentinel v0] Resolved: {primary_ip}")
    except socket.gaierror:
        print(f"[sentinel v0] Could not resolve {host} — check the name and try again.")
        return 1

    if args.ports:
        ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()]
    else:
        ports = sorted(COMMON_PORTS)

    print(f"[sentinel v0] Scanning {len(ports)} ports (threaded)...")
    open_ports = scan_ports(primary_ip, ports)
    print(f"[sentinel v0] Open: {open_ports if open_ports else 'none'}")

    print("[sentinel v0] Grabbing headers...")
    headers, status, note = grab_headers(host, use_https)

    report = build_report(args.target, host, ips, open_ports, headers, status, note)

    import os
    out = args.out or os.path.join("reports", f"{host}-{datetime.now().strftime('%Y-%m-%d')}.md")
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w") as f:
        f.write(report)
    print(f"[sentinel v0] Report saved: {out}")
    print("")
    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
