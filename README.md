# CyberSleuth-Lite

**CyberSleuth-Lite** is a lightweight, beginner-friendly Python command-line utility built to automate passive Open Source Intelligence (OSINT) reconnaissance on domain names and IP addresses.

## Features
- **Host Resolution & IP Geolocation:** Resolves domains to IPv4 addresses and retrieves public ISP, organization, country, and city details using `ip-api.com`.
- **DNS Enumeration:** Queries `A`, `MX` (mail exchange), and `TXT` (e.g., SPF policy) records using `dnspython`.
- **HTTP Header & Banner Inspection:** Performs a passive HTTP/HTTPS request to inspect server banners (`Server`, `X-Powered-By`) and check for common security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`).
- **Automated Reporting:** Outputs results cleanly to the terminal and exports a timestamp-ready text report (`<target>_recon_report.txt`).

## Installation

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/alihsain/CyberSleuth-Lite.git](https://github.com/yourusername/CyberSleuth-Lite.git)
   cd CyberSleuth-Lite

## ⚠️ Responsible Use & Disclaimer

**CyberSleuth-Lite** is developed strictly for **educational purposes, security research, and authorized passive reconnaissance**. 

- **Passive Data Only:** This tool only queries publicly available DNS records, public IP geolocation APIs, and standard HTTP response headers. It does not perform active port scanning, brute-forcing, or exploitation.
- **Authorization Required:** Only run this tool against domains you own or have explicit permission to assess.
- **No Liability:** The author assumes no responsibility or liability for any misuse, unauthorized scanning, or damage caused by this software. Users are solely responsible for complying with all applicable local and international laws.