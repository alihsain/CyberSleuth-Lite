#!/usr/bin/env python3
"""
CyberSleuth-Lite: A beginner-friendly passive OSINT reconnaissance tool.
"""

import argparse
import ipaddress
import socket
import sys
import dns.resolver
import requests


def clean_target(raw_target):
    """Strip protocols (http://, https://) and trailing slashes from input."""
    target = raw_target.strip().lower()
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    return target.split("/")[0]


def is_ip_address(target):
    """Check if the input string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def resolve_target(target):
    """Resolve a domain to an IPv4 address, or return the IP directly."""
    if is_ip_address(target):
        return target
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def get_dns_records(domain):
    """Query A, MX, and TXT DNS records for a given domain."""
    records = {"A": [], "MX": [], "TXT": []}
    if is_ip_address(domain):
        return records

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 5.0

    for record_type in ["A", "MX", "TXT"]:
        try:
            answers = resolver.resolve(domain, record_type)
            for rdata in answers:
                records[record_type].append(rdata.to_text())
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout, Exception):
            pass

    return records


def get_geolocation(ip_addr):
    """Fetch public geolocation and ISP details from ip-api.com."""
    url = f"http://ip-api.com/json/{ip_addr}"
    try:
        response = requests.get(url, timeout=5)
        data = response.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country", "Unknown"),
                "region": data.get("regionName", "Unknown"),
                "city": data.get("city", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
            }
    except requests.RequestException:
        pass
    return None


def get_http_headers(target):
    """Perform a passive HTTP GET request to inspect server banners and security headers."""
    headers_info = {
        "status_code": None,
        "server": "Not Disclosed",
        "powered_by": "Not Disclosed",
        "hsts": "[MISSING]",
        "x_content_type": "[MISSING]",
        "x_frame": "[MISSING]",
    }

    for scheme in ["https://", "http://"]:
        try:
            response = requests.get(
                f"{scheme}{target}",
                timeout=5,
                headers={"User-Agent": "CyberSleuth-Lite/1.0 (Educational OSINT Tool)"},
                allow_redirects=True,
            )
            resp_headers = response.headers
            headers_info["status_code"] = response.status_code
            headers_info["server"] = resp_headers.get("Server", "Not Disclosed")
            headers_info["powered_by"] = resp_headers.get("X-Powered-By", "Not Disclosed")

            if "Strict-Transport-Security" in resp_headers:
                headers_info["hsts"] = "[PRESENT]"
            if "X-Content-Type-Options" in resp_headers:
                headers_info["x_content_type"] = "[PRESENT]"
            if "X-Frame-Options" in resp_headers:
                headers_info["x_frame"] = "[PRESENT]"
            break
        except requests.RequestException:
            continue

    return headers_info


def format_report(target, ip_addr, geo, dns_records, http_info, output_file):
    """Build the formatted text report string."""
    lines = [
        "=" * 54,
        f"CYBERSLEUTH-LITE RECON REPORT: {target}",
        "=" * 54,
        f"[+] Target IP         : {ip_addr}",
    ]

    if geo:
        lines.append(f"[+] Location          : {geo['country']}, {geo['region']} ({geo['city']})")
        lines.append(f"[+] ISP / Org         : {geo['isp']} ({geo['org']})")
    else:
        lines.append("[+] Location          : Unavailable")

    lines.append("\n[+] DNS Records:")
    if is_ip_address(target):
        lines.append("    - Skipped (Target provided as an IP address)")
    else:
        for rtype in ["A", "MX", "TXT"]:
            values = dns_records.get(rtype, [])
            if values:
                for val in values:
                    lines.append(f"    - {rtype:<15} : {val}")
            else:
                lines.append(f"    - {rtype:<15} : None found")

    lines.append("\n[+] HTTP Banners & Security Headers:")
    if http_info["status_code"]:
        lines.append(f"    - HTTP Status     : {http_info['status_code']}")
        lines.append(f"    - Server          : {http_info['server']}")
        lines.append(f"    - X-Powered-By    : {http_info['powered_by']}")
        lines.append(f"    - Security Check  : {http_info['hsts']} Strict-Transport-Security (HSTS)")
        lines.append(f"    - Security Check  : {http_info['x_content_type']} X-Content-Type-Options")
        lines.append(f"    - Security Check  : {http_info['x_frame']} X-Frame-Options")
    else:
        lines.append("    - Could not connect to web server (HTTP/HTTPS)")

    lines.append(f"\n[+] Export Status     : Saved to {output_file}")
    lines.append("=" * 54)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="CyberSleuth-Lite: Automated passive OSINT reconnaissance tool."
    )
    parser.add_argument("target", help="Target domain name (e.g., example.com) or IPv4 address")
    args = parser.parse_args()

    target = clean_target(args.target)
    print(f"[*] Running passive reconnaissance on: {target}...\n")

    ip_addr = resolve_target(target)
    if not ip_addr:
        print(f"[!] Error: Could not resolve '{target}'. Check the domain name or your internet connection.")
        sys.exit(1)

    geo = get_geolocation(ip_addr)
    dns_records = get_dns_records(target)
    http_info = get_http_headers(target)

    safe_filename = target.replace(":", "_")
    output_file = f"{safe_filename}_recon_report.txt"

    report = format_report(target, ip_addr, geo, dns_records, http_info, output_file)
    print(report)

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(report + "\n")


if __name__ == "__main__":
    main()