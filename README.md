# CyberSleuth-Lite

A lightweight, beginner-friendly Python command-line tool for OSINT reconnaissance on domain names and IP addresses.

## Features
- **Geolocation:** country, city, ISP and organization via `ip-api.com`.
- **DNS:** `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT` and DMARC records.
- **HTTP headers:** server banners and common security headers, with a warning if HTTPS fails.
- **Reports:** timestamped text or JSON files.

## Installation
```bash
git clone https://github.com/alihsain/CyberSleuth-Lite.git
cd CyberSleuth-Lite
pip install -r requirements.txt
```

## Usage
```bash
python cybersleuth.py example.com
python cybersleuth.py https://example.com/page --json
python cybersleuth.py 8.8.8.8 --output report.txt
```
Ports and paths in the input are ignored; the HTTP check uses the default ports.

## Limitations
- The free `ip-api.com` endpoint uses unencrypted HTTP, is rate limited and is for non-commercial use only.
- The HTTP check connects directly to the target (following redirects), so it can appear in server logs. It is not strictly passive.
- A header being present does not mean it is configured well.

## Responsible Use & Disclaimer
This tool is for **education, security research and authorized reconnaissance**. It does not port scan, brute-force or exploit. Only run it against domains you own or have permission to assess. The author accepts no liability for misuse; you are responsible for complying with applicable laws.