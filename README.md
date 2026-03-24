# 🔍 recon-tool

> Automated reconnaissance tool that chains **Nmap → Shodan → ExploitDB** to identify open services, enrich with internet intelligence, and surface known exploits — generating structured Markdown and JSON reports.

Built for penetration testers and security researchers who want a repeatable, documented recon workflow.

---

## Features

- **Nmap Integration** — Service and version detection across custom port ranges
- **Shodan Enrichment** — Per-host lookup: org, ISP, OS, CVEs, banners, tags (no third-party lib needed)
- **ExploitDB Lookup** — `searchsploit` queries per service, cross-referenced with Shodan CVEs
- **Dual Report Output** — Markdown (human-readable) + JSON (pipeline-friendly)
- **CLI-first Design** — Scriptable, no GUI dependencies
- **Aggressive Mode** — Optional OS detection and NSE script scanning

---

## Requirements

| Tool | Install |
|------|---------|
| Python 3.10+ | `sudo apt install python3` |
| Nmap | `sudo apt install nmap` |
| ExploitDB / searchsploit | `sudo apt install exploitdb` |
| Shodan API key | [shodan.io](https://account.shodan.io) (free tier works) |

> ⚠️ Works out of the box on Kali Linux. No pip installs needed — Shodan is queried via stdlib `urllib`.

---

## Installation

```bash
git clone https://github.com/yourusername/recon-tool.git
cd recon-tool
chmod +x recon.py
```

---

## Shodan API Key Setup

**Option A — Environment variable (recommended, keeps key out of shell history):**
```bash
export SHODAN_API_KEY=your_key_here
python3 recon.py -t 10.10.10.5
```

**Option B — CLI flag:**
```bash
python3 recon.py -t 10.10.10.5 --shodan-key your_key_here
```

---

## Usage

```bash
python3 recon.py -t <target> [options]
```

### Options

| Flag | Description |
|------|-------------|
| `-t`, `--target` | Target IP, CIDR range, or hostname (**required**) |
| `-p`, `--ports` | Port range (e.g. `22,80,443` or `1-65535`). Default: top 1000 |
| `--shodan-key KEY` | Shodan API key (or set `SHODAN_API_KEY` env var) |
| `--no-shodan` | Skip Shodan enrichment |
| `--aggressive` | Enable Nmap `-A` (OS detection + NSE scripts) |
| `--no-exploitdb` | Skip ExploitDB lookup |
| `--output-dir` | Output directory for reports (default: `reports/`) |

### Examples

```bash
# Full chain: Nmap + Shodan + ExploitDB
python3 recon.py -t 192.168.1.1 --shodan-key YOUR_KEY

# Custom ports + aggressive mode
python3 recon.py -t 10.10.10.5 -p 1-65535 --aggressive --shodan-key YOUR_KEY

# Nmap + ExploitDB only (no Shodan)
python3 recon.py -t 192.168.1.1 --no-shodan

# Subnet scan
python3 recon.py -t 192.168.1.0/24 -p 22,80,443 --shodan-key YOUR_KEY

# Nmap only, custom output dir
python3 recon.py -t scanme.nmap.org --no-shodan --no-exploitdb --output-dir ./my_reports
```

---

## Sample Output

### Terminal

```
[*] Starting Nmap scan on: 192.168.1.10
[+] 192.168.1.10:22/tcp  → ssh OpenSSH 7.4
[+] 192.168.1.10:80/tcp  → http Apache httpd 2.4.6
[+] Found 2 open port(s).

── STEP 3: Shodan Enrichment ──
[*] Querying Shodan: 192.168.1.10
[+] Shodan data found:
    Org        : DigitalOcean
    ISP        : DigitalOcean LLC
    Location   : Frankfurt, Germany
    OS         : Ubuntu
    Tags       : cloud
    Open Ports : 22, 80, 443
    CVEs       : CVE-2023-38408, CVE-2021-41617 (+1 more)

── STEP 4: ExploitDB Lookup ──
  Port    22  (OpenSSH 7.4)      [!] 4 exploit(s)
             → [40136] OpenSSH 7.2p1 - Username Enumeration [Remote]
  Port    80  (Apache 2.4.6)     [!] 3 exploit(s)

[+] Reports saved:
    Markdown : reports/192.168.1.10_20240315_142301.md
    JSON     : reports/192.168.1.10_20240315_142301.json
```

### Markdown Report Structure

```
# Recon Report: `192.168.1.10`
Date | Open Ports | Vulnerable Services | ExploitDB Matches | Shodan CVEs

## Shodan Host Intelligence
Org, ISP, Location, OS, Hostnames, Tags, CVEs, Service Banners (collapsible)

## Open Ports & Services (Nmap)
| Port | Proto | Service | Product | Version | Exploits |

## ExploitDB Findings
| EDB-ID | Title | Type | Platform |
```

---

## Roadmap

- [x] Nmap service/version detection
- [x] Shodan host enrichment (org, ISP, CVEs, banners)
- [x] ExploitDB lookup with Shodan CVE cross-referencing
- [ ] NVD/CVSS score lookup per CVE
- [ ] HTML report with severity colour-coding
- [ ] Nuclei template auto-suggestion per service
- [ ] Slack/webhook alert for critical findings

---

## Ethical Use & Disclaimer

This tool is intended **exclusively for authorized penetration testing, CTF challenges, and security research** on systems you own or have explicit written permission to test.

Unauthorized scanning is illegal under the Computer Misuse Act (UK), CFAA (US), and equivalent laws in most jurisdictions. The author assumes no liability for misuse.

---

## Author

**Vipul Kumar**  
· [GitHub](https://github.com/Vipul1231-ne)  
CEH | OSCP (in progress)

