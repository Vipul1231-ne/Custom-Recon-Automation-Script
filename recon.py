#!/usr/bin/env python3
"""
recon.py - Automated Recon Tool
Chain: Nmap → Shodan → ExploitDB → Report

Usage:
  python3 recon.py -t <target> --shodan-key <YOUR_KEY>
  python3 recon.py -t 10.10.10.5 -p 1-65535 --aggressive --shodan-key <KEY>
  python3 recon.py -t 192.168.1.1 --no-shodan
"""

import subprocess
import json
import argparse
import sys
import re
import os
import datetime
import socket
import urllib.request
import urllib.error
from pathlib import Path


# ─────────────────────────────────────────────
# ANSI Colors
# ─────────────────────────────────────────────
class Color:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def banner():
    print(f"""{Color.CYAN}{Color.BOLD}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
  Recon Tool | Nmap → Shodan → ExploitDB
{Color.RESET}""")

def section(title: str):
    print(f"\n{Color.BLUE}{Color.BOLD}{'─'*50}\n  {title}\n{'─'*50}{Color.RESET}")


# ─────────────────────────────────────────────
# STEP 1: Nmap
# ─────────────────────────────────────────────
def run_nmap(target: str, ports: str = None, aggressive: bool = False) -> str:
    """Run Nmap -sV scan, return raw XML string."""
    section("STEP 1: Nmap Scan")
    print(f"{Color.YELLOW}Target: {target}{Color.RESET}")

    cmd = ["nmap", "-sV", "--open", "-oX", "-"]
    if aggressive:
        cmd += ["-A"]
    cmd += ["-p", ports] if ports else ["--top-ports", "1000"]
    cmd.append(target)

    print(f"{Color.YELLOW}Command: {' '.join(cmd)}{Color.RESET}\n")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            print(f"{Color.RED}[!] Nmap error:\n{result.stderr}{Color.RESET}")
            sys.exit(1)
        return result.stdout
    except FileNotFoundError:
        print(f"{Color.RED}[!] Nmap not found. Run: sudo apt install nmap{Color.RESET}")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print(f"{Color.RED}[!] Nmap timed out.{Color.RESET}")
        sys.exit(1)


# ─────────────────────────────────────────────
# STEP 2: Parse Nmap XML
# ─────────────────────────────────────────────
def parse_nmap_xml(xml_output: str) -> tuple:
    """
    Parse Nmap XML into service dicts + unique IP list.
    Returns: (services, unique_ips)
    """
    import xml.etree.ElementTree as ET

    services   = []
    unique_ips = []

    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError as e:
        print(f"{Color.RED}[!] XML parse error: {e}{Color.RESET}")
        return services, unique_ips

    for host in root.findall("host"):
        addr_el = host.find("address")
        ip = addr_el.get("addr") if addr_el is not None else "unknown"

        if ip not in unique_ips:
            unique_ips.append(ip)

        ports_el = host.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            svc_el = port_el.find("service")
            entry = {
                "ip":        ip,
                "port":      port_el.get("portid"),
                "protocol":  port_el.get("protocol"),
                "state":     "open",
                "service":   svc_el.get("name",      "unknown") if svc_el is not None else "unknown",
                "product":   svc_el.get("product",   "")        if svc_el is not None else "",
                "version":   svc_el.get("version",   "")        if svc_el is not None else "",
                "extrainfo": svc_el.get("extrainfo", "")        if svc_el is not None else "",
                "shodan":    None,
                "exploits":  [],
            }
            services.append(entry)
            print(f"  {Color.GREEN}[+]{Color.RESET} {ip}:{entry['port']}/{entry['protocol']}"
                  f"  →  {entry['service']} {entry['product']} {entry['version']}")

    print(f"\n{Color.GREEN}[✓] {len(services)} open port(s) across {len(unique_ips)} host(s).{Color.RESET}")
    return services, unique_ips


# ─────────────────────────────────────────────
# STEP 3: Shodan Enrichment
# ─────────────────────────────────────────────
def resolve_to_ip(target: str) -> str:
    """Resolve hostname → IP. Returns original string if already an IP."""
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", target):
        return target
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def shodan_host_lookup(ip: str, api_key: str) -> dict:
    """
    Query Shodan REST API for a single IP.
    No third-party libraries needed — uses stdlib urllib.
    Returns structured host dict or None.
    """
    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "recon-tool/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
            return {
                "ip":          data.get("ip_str", ip),
                "org":         data.get("org",          "N/A"),
                "isp":         data.get("isp",          "N/A"),
                "country":     data.get("country_name", "N/A"),
                "city":        data.get("city",         "N/A"),
                "hostnames":   data.get("hostnames",    []),
                "domains":     data.get("domains",      []),
                "os":          data.get("os",           "N/A"),
                "last_update": data.get("last_update",  "N/A"),
                "open_ports":  data.get("ports",        []),
                "vulns":       list(data.get("vulns", {}).keys()),
                "tags":        data.get("tags",         []),
                "banners":     _extract_banners(data.get("data", [])),
            }
    except urllib.error.HTTPError as e:
        codes = {401: "Invalid API key", 403: "Forbidden", 404: "No data for this IP"}
        print(f"  {Color.YELLOW}[~] Shodan {e.code}: {codes.get(e.code, 'HTTP error')} ({ip}){Color.RESET}")
        return None
    except Exception as e:
        print(f"  {Color.YELLOW}[~] Shodan error for {ip}: {e}{Color.RESET}")
        return None


def _extract_banners(data_items: list) -> list:
    """Pull port/banner/product info from Shodan service data array."""
    banners = []
    for item in data_items[:10]:
        banners.append({
            "port":    item.get("port", ""),
            "product": item.get("product", ""),
            "banner":  item.get("data", "").strip()[:300],
            "cpe":     item.get("cpe", []),
        })
    return banners


def _print_shodan_summary(h: dict):
    print(f"  {Color.GREEN}[+] Shodan data found:{Color.RESET}")
    print(f"      Org        : {h['org']}")
    print(f"      ISP        : {h['isp']}")
    print(f"      Location   : {h['city']}, {h['country']}")
    print(f"      OS         : {h['os']}")
    print(f"      Hostnames  : {', '.join(h['hostnames']) or 'none'}")
    print(f"      Tags       : {', '.join(h['tags']) or 'none'}")
    print(f"      Open Ports : {', '.join(map(str, h['open_ports']))}")
    if h["vulns"]:
        top = ", ".join(h["vulns"][:5])
        more = f" (+{len(h['vulns'])-5} more)" if len(h["vulns"]) > 5 else ""
        print(f"      {Color.RED}CVEs       : {top}{more}{Color.RESET}")
    else:
        print(f"      CVEs       : {Color.GREEN}none reported by Shodan{Color.RESET}")


def enrich_with_shodan(services: list, unique_ips: list, api_key: str) -> tuple:
    """
    Query Shodan once per unique IP, attach data to matching service entries.
    Returns: (enriched_services, shodan_host_map)
    """
    section("STEP 3: Shodan Enrichment")
    shodan_map = {}

    for ip in unique_ips:
        print(f"{Color.YELLOW}[*] Querying Shodan: {ip}{Color.RESET}")
        resolved = resolve_to_ip(ip)
        if not resolved:
            print(f"  {Color.RED}[!] Could not resolve {ip} — skipping{Color.RESET}")
            continue

        host_data = shodan_host_lookup(resolved, api_key)
        if host_data:
            shodan_map[ip] = host_data
            _print_shodan_summary(host_data)

    # Attach to service entries
    for svc in services:
        svc["shodan"] = shodan_map.get(svc["ip"])

    return services, shodan_map


# ─────────────────────────────────────────────
# STEP 4: ExploitDB
# ─────────────────────────────────────────────
def search_exploitdb(query: str) -> list:
    """Run searchsploit --json and return parsed exploit list."""
    if not query.strip():
        return []
    try:
        result = subprocess.run(
            ["searchsploit", "--json", query],
            capture_output=True, text=True, timeout=30
        )
        data = json.loads(result.stdout)
        return [
            {
                "title":    item.get("Title",    ""),
                "path":     item.get("Path",     ""),
                "type":     item.get("Type",     ""),
                "platform": item.get("Platform", ""),
                "edb_id":   item.get("EDB-ID",   ""),
            }
            for item in data.get("RESULTS_EXPLOIT", [])
        ]
    except FileNotFoundError:
        print(f"{Color.YELLOW}[!] searchsploit not found: sudo apt install exploitdb{Color.RESET}")
        return []
    except (json.JSONDecodeError, subprocess.TimeoutExpired):
        return []


def lookup_all_exploits(services: list) -> list:
    """
    ExploitDB lookup per service.
    Bonus: also searches Shodan-reported CVEs for deeper coverage.
    """
    section("STEP 4: ExploitDB Lookup")

    for svc in services:
        product  = svc.get("product",  "")
        version  = svc.get("version",  "")
        svc_name = svc.get("service",  "")

        # Primary lookup
        exploits = search_exploitdb(f"{product} {version}")

        # Fallback to service name
        if not exploits:
            exploits = search_exploitdb(f"{svc_name} {version}")

        # Bonus: cross-reference Shodan CVEs
        shodan     = svc.get("shodan") or {}
        seen_ids   = {e["edb_id"] for e in exploits}
        for cve in shodan.get("vulns", [])[:5]:
            for ex in search_exploitdb(cve):
                if ex["edb_id"] not in seen_ids:
                    exploits.append(ex)
                    seen_ids.add(ex["edb_id"])

        svc["exploits"] = exploits

        label  = f"{product or svc_name} {version}".strip()
        status = (f"{Color.RED}[!] {len(exploits)} exploit(s){Color.RESET}"
                  if exploits else f"{Color.GREEN}[ ] clean{Color.RESET}")
        print(f"  Port {svc['port']:>5}  ({label:<30}) {status}")

        for ex in exploits[:3]:
            print(f"             → [{ex['edb_id']:>5}] {ex['title']} [{ex['type']}]")

    return services


# ─────────────────────────────────────────────
# STEP 5: Report Generation
# ─────────────────────────────────────────────
def generate_report(target: str, services: list, shodan_map: dict, output_dir: str = "reports"):
    """Write Markdown + JSON reports to output_dir."""
    section("STEP 5: Generating Reports")

    Path(output_dir).mkdir(exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = re.sub(r"[^\w\-.]", "_", target)
    base      = f"{output_dir}/{safe_name}_{timestamp}"

    # ── JSON ──
    json_path = f"{base}.json"
    with open(json_path, "w") as f:
        json.dump({"target": target, "timestamp": timestamp,
                   "shodan": shodan_map, "services": services}, f, indent=2)

    # ── Markdown ──
    md_path       = f"{base}.md"
    total_exploits = sum(len(s.get("exploits", [])) for s in services)
    vuln_services  = [s for s in services if s.get("exploits")]
    all_cves       = sorted({c for h in shodan_map.values() for c in h.get("vulns", [])})

    with open(md_path, "w") as f:

        # ── Header ──
        f.write(f"# Recon Report: `{target}`\n\n")
        f.write(f"| | |\n|---|---|\n")
        f.write(f"| **Date** | {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} |\n")
        f.write(f"| **Open Ports** | {len(services)} |\n")
        f.write(f"| **Vulnerable Services** | {len(vuln_services)} |\n")
        f.write(f"| **ExploitDB Matches** | {total_exploits} |\n")
        f.write(f"| **Shodan CVEs** | {len(all_cves)} |\n\n---\n\n")

        # ── Shodan Section ──
        if shodan_map:
            f.write("## Shodan Host Intelligence\n\n")
            for ip, h in shodan_map.items():
                f.write(f"### {ip}\n\n")
                f.write("| Field | Value |\n|---|---|\n")
                f.write(f"| **Org** | {h['org']} |\n")
                f.write(f"| **ISP** | {h['isp']} |\n")
                f.write(f"| **Location** | {h['city']}, {h['country']} |\n")
                f.write(f"| **OS** | {h['os']} |\n")
                f.write(f"| **Hostnames** | {', '.join(h['hostnames']) or '—'} |\n")
                f.write(f"| **Tags** | {', '.join(h['tags']) or '—'} |\n")
                f.write(f"| **Last Seen** | {h['last_update']} |\n")
                f.write(f"| **Shodan Ports** | {', '.join(map(str, h['open_ports']))} |\n\n")

                if h["vulns"]:
                    f.write("**⚠️ CVEs reported by Shodan:**\n\n")
                    for cve in h["vulns"]:
                        f.write(f"- [{cve}](https://nvd.nist.gov/vuln/detail/{cve})\n")
                    f.write("\n")

                if h["banners"]:
                    f.write("<details><summary>📡 Service Banners</summary>\n\n")
                    for b in h["banners"]:
                        f.write(f"**Port {b['port']} — {b['product']}**\n```\n{b['banner']}\n```\n\n")
                    f.write("</details>\n\n")

            f.write("---\n\n")

        # ── Nmap Port Table ──
        f.write("## Open Ports & Services\n\n")
        f.write("| Port | Proto | Service | Product | Version | Exploits |\n")
        f.write("|------|-------|---------|---------|---------|----------|\n")
        for svc in services:
            count = len(svc.get("exploits", []))
            flag  = f"⚠️ {count}" if count else "✅ 0"
            f.write(f"| {svc['port']} | {svc['protocol']} | {svc['service']} "
                    f"| {svc['product']} | {svc['version']} | {flag} |\n")
        f.write("\n---\n\n")

        # ── ExploitDB Findings ──
        f.write("## ExploitDB Findings\n\n")
        if not vuln_services:
            f.write("No exploit matches found.\n\n")
        else:
            for svc in vuln_services:
                label = f"{svc['product'] or svc['service']} {svc['version']}".strip()
                f.write(f"### Port {svc['port']} — {label}\n\n")
                f.write("| EDB-ID | Title | Type | Platform |\n")
                f.write("|--------|-------|------|----------|\n")
                for ex in svc["exploits"]:
                    url = f"https://www.exploit-db.com/exploits/{ex['edb_id']}"
                    f.write(f"| [{ex['edb_id']}]({url}) | {ex['title']} | {ex['type']} | {ex['platform']} |\n")
                f.write("\n")

        f.write("---\n\n## Disclaimer\n\n")
        f.write("> This tool is for **authorized penetration testing and security research only**. "
                "Unauthorized scanning is illegal. Always obtain written permission before testing.\n")

    print(f"\n{Color.GREEN}[+] Reports written:{Color.RESET}")
    print(f"    Markdown : {md_path}")
    print(f"    JSON     : {json_path}")
    return md_path, json_path


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        description="Recon: Nmap → Shodan → ExploitDB → Report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 recon.py -t 192.168.1.1 --shodan-key YOUR_KEY
  python3 recon.py -t 10.10.10.5 -p 1-65535 --aggressive --shodan-key YOUR_KEY
  python3 recon.py -t scanme.nmap.org --no-shodan
  python3 recon.py -t 192.168.1.0/24 -p 22,80,443 --shodan-key YOUR_KEY

Tip: avoid exposing your key in shell history:
  export SHODAN_API_KEY=your_key_here
  python3 recon.py -t 10.10.10.5
        """
    )
    parser.add_argument("-t",  "--target",      required=True,
                        help="Target IP, CIDR range, or hostname")
    parser.add_argument("-p",  "--ports",        default=None,
                        help="Port spec (e.g. 22,80,443 or 1-65535). Default: top 1000")
    parser.add_argument("--aggressive",          action="store_true",
                        help="Nmap -A: OS detection + script scanning")
    parser.add_argument("--shodan-key",          default=os.environ.get("SHODAN_API_KEY"),
                        metavar="KEY",
                        help="Shodan API key (or set SHODAN_API_KEY env var)")
    parser.add_argument("--no-shodan",           action="store_true",
                        help="Skip Shodan enrichment")
    parser.add_argument("--no-exploitdb",        action="store_true",
                        help="Skip ExploitDB lookup")
    parser.add_argument("--output-dir",          default="reports",
                        help="Report output directory (default: reports/)")
    return parser.parse_args()


def main():
    banner()
    args = parse_args()

    # Step 1: Nmap
    xml_output = run_nmap(args.target, args.ports, args.aggressive)

    # Step 2: Parse
    section("STEP 2: Parsing Nmap Results")
    services, unique_ips = parse_nmap_xml(xml_output)
    if not services:
        print(f"{Color.YELLOW}[!] No open ports found. Exiting.{Color.RESET}")
        sys.exit(0)

    # Step 3: Shodan
    shodan_map = {}
    if not args.no_shodan:
        if not args.shodan_key:
            print(f"\n{Color.YELLOW}[!] No Shodan API key. "
                  f"Pass --shodan-key or export SHODAN_API_KEY. Skipping.{Color.RESET}")
        else:
            services, shodan_map = enrich_with_shodan(services, unique_ips, args.shodan_key)
    else:
        print(f"\n{Color.YELLOW}[~] Shodan skipped (--no-shodan).{Color.RESET}")

    # Step 4: ExploitDB
    if not args.no_exploitdb:
        services = lookup_all_exploits(services)
    else:
        print(f"\n{Color.YELLOW}[~] ExploitDB skipped (--no-exploitdb).{Color.RESET}")

    # Step 5: Report
    generate_report(args.target, services, shodan_map, args.output_dir)

    print(f"\n{Color.CYAN}{Color.BOLD}[✓] Recon complete.{Color.RESET}\n")


if __name__ == "__main__":
    main()
