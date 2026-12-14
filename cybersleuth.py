#!/usr/bin/env python3
"""
CyberSleuth-Lite: A beginner-friendly OSINT reconnaissance tool.
"""

import argparse
import ipaddress
import json
import re
import socket
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import requests

USER_AGENT = "CyberSleuth-Lite/1.1 (Educational OSINT Tool)"
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def is_ip_address(target):
    """Check if the input string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def clean_target(raw_target):
    """Reduce a URL or host to a bare hostname or IP. Return None if invalid."""
    target = raw_target.strip().lower()
    if is_ip_address(target):
        return target
    if "://" not in target:
        target = "//" + target
    try:
        host = urlsplit(target).hostname
        if not host:
            return None
        if is_ip_address(host):
            return host
        host = host.rstrip(".").encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return None
    return host if re.fullmatch(r"[a-z0-9_.-]+", host) else None


def resolve_target(target):
    """Return the first IP address for a host (IPv4 preferred), or None."""
    if is_ip_address(target):
        return target
    try:
        results = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return None
    results.sort(key=lambda r: r[0] != socket.AF_INET)
    return results[0][4][0] if results else None


def query_dns(resolver, name, record_type):
    """Return a list of records, [] if none exist, or None if the lookup failed."""
    try:
        return [r.to_text() for r in resolver.resolve(name, record_type)]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except dns.exception.DNSException:
        return None


def get_dns_records(domain):
    """Query common DNS records, plus the DMARC policy, for a domain."""
    if is_ip_address(domain):
        return {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    records = {t: query_dns(resolver, domain, t) for t in RECORD_TYPES}
    records["DMARC"] = query_dns(resolver, f"_dmarc.{domain}", "TXT")
    return records


def get_geolocation(ip_addr):
    """Fetch public geolocation and ISP details from ip-api.com."""
    if not ipaddress.ip_address(ip_addr).is_global:
        return None
    try:
        data = requests.get(f"http://ip-api.com/json/{ip_addr}", timeout=5).json()
    except (requests.RequestException, ValueError):
        return None
    if data.get("status") != "success":
        return None
    keys = {"country": "country", "region": "regionName", "city": "city",
            "isp": "isp", "org": "org"}
    return {name: data.get(key) or "Unknown" for name, key in keys.items()}


def get_http_headers(target):
    """Request the site (HTTPS first, then HTTP) and inspect response headers."""
    host = f"[{target}]" if ":" in target else target
    errors = []
    for scheme in ["https", "http"]:
        try:
            with requests.get(f"{scheme}://{host}", timeout=5, stream=True,
                              headers={"User-Agent": USER_AGENT}) as response:
                headers = response.headers
                security = {h: h in headers for h in SECURITY_HEADERS}
                # Browsers ignore HSTS sent over plain HTTP.
                if not response.url.startswith("https://"):
                    security["Strict-Transport-Security"] = False
                return {
                    "status_code": response.status_code,
                    "final_url": response.url,
                    "server": headers.get("Server", "Not Disclosed"),
                    "powered_by": headers.get("X-Powered-By", "Not Disclosed"),
                    "security": security,
                    "errors": errors,
                }
        except requests.RequestException as exc:
            errors.append(f"{scheme.upper()} failed: {type(exc).__name__}")
    return {"status_code": None, "errors": errors}


def format_report(data):
    """Build the text report."""
    lines = [
        "=" * 54,
        f"CYBERSLEUTH-LITE RECON REPORT: {data['target']}",
        f"Generated: {data['timestamp']}",
        "=" * 54,
        f"[+] Target IP         : {data['ip']}",
    ]
    geo = data["geolocation"]
    if geo:
        lines.append(f"[+] Location          : {geo['country']}, {geo['region']} ({geo['city']})")
        lines.append(f"[+] ISP / Org         : {geo['isp']} ({geo['org']})")
    else:
        lines.append("[+] Location          : Unavailable")

    lines.append("\n[+] DNS Records:")
    if not data["dns"]:
        lines.append("    - Skipped (Target provided as an IP address)")
    for rtype, values in data["dns"].items():
        if values is None:
            values = ["Lookup failed"]
        for value in values or ["None found"]:
            lines.append(f"    - {rtype:<15} : {value}")

    lines.append("\n[+] HTTP Banners & Security Headers:")
    http = data["http"]
    for error in http["errors"]:
        lines.append(f"    - Warning         : {error}")
    if http["status_code"]:
        lines.append(f"    - Final URL       : {http['final_url']}")
        lines.append(f"    - HTTP Status     : {http['status_code']}")
        lines.append(f"    - Server          : {http['server']}")
        lines.append(f"    - X-Powered-By    : {http['powered_by']}")
        for name, present in http["security"].items():
            mark = "[PRESENT]" if present else "[MISSING]"
            lines.append(f"    - Security Check  : {mark} {name}")
    else:
        lines.append("    - Could not connect to web server (HTTP/HTTPS)")
    lines.append("=" * 54)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="CyberSleuth-Lite: Automated OSINT reconnaissance tool."
    )
    parser.add_argument("target", help="Domain name, URL, or IP address")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("-o", "--output", help="Report file path")
    args = parser.parse_args()

    target = clean_target(args.target)
    if not target:
        parser.error(f"invalid target: {args.target!r}")
    print(f"[*] Running reconnaissance on: {target}...\n", file=sys.stderr)

    ip_addr = resolve_target(target)
    if not ip_addr:
        sys.exit(f"[!] Error: Could not resolve '{target}'. "
                 "Check the domain name or your internet connection.")

    now = datetime.now(timezone.utc)
    data = {
        "target": target,
        "timestamp": now.isoformat(timespec="seconds"),
        "ip": ip_addr,
        "geolocation": get_geolocation(ip_addr),
        "dns": get_dns_records(target),
        "http": get_http_headers(target),
    }
    report = json.dumps(data, indent=2) if args.json else format_report(data)
    print(report)

    extension = "json" if args.json else "txt"
    output = args.output or (
        f"{target.replace(':', '_')}_{now:%Y%m%dT%H%M%SZ}_recon_report.{extension}"
    )
    try:
        with open(output, "w", encoding="utf-8") as file:
            file.write(report + "\n")
    except OSError as exc:
        sys.exit(f"[!] Could not save report: {exc}")
    print(f"\n[+] Saved to {output}", file=sys.stderr)


if __name__ == "__main__":
    main()