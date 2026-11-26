#!/usr/bin/env python3
"""
Honeypot Telemetry Parser, Threat Intelligence Enricher & MITRE ATT&CK Mapper
"""

import csv
import ipaddress
import json
import os
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import socket
import urllib3.util.connection as urllib3_cn
urllib3_cn.allowed_gai_family = lambda: socket.AF_INET

import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

COWRIE_LOG = Path("data/cowrie/logs/cowrie.json")
OPENCANARY_LOG = Path("data/opencanary/opencanary.log")
CACHE_FILE = Path("data/ioc_cache.json")
OUT_CSV = Path("sample_outputs/enriched_iocs.csv")
OUT_MD = Path("sample_outputs/threat_summary.md")


def load_cache() -> dict:
    if CACHE_FILE.exists():
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    return {"ips": {}, "hashes": {}}


def save_cache(cache: dict) -> None:
    CACHE_FILE.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved)
    except ValueError:
        return False


def map_command_to_attack(cmd: str) -> tuple[str, str]:
    c = cmd.strip().lower()
    if any(k in c for k in ("wget ", "curl ", "tftp ", "scp ")):
        return ("T1105", "Ingress Tool Transfer")
    if any(k in c for k in ("uname", "lscpu", "arch", "cat /proc/cpuinfo", "lsb_release")):
        return ("T1082", "System Information Discovery")
    if c.split() and c.split()[0] in ("whoami", "id", "w", "who"):
        return ("T1033", "System Owner/User Discovery")
    if "/etc/passwd" in c or "/etc/shadow" in c:
        return ("T1087.001", "Account Discovery: Local Account")
    return ("T1059.004", "Command and Scripting Interpreter: Unix Shell")


def enrich_ip(ip_str: str, cache: dict) -> dict:
    if not is_public_ip(ip_str):
        return {
            "score": "N/A",
            "isp": "Private/Simulated Lab Network",
            "country": "LOCAL",
            "status": "INTERNAL_IP",
        }
    if ip_str in cache["ips"]:
        return cache["ips"][ip_str]
    if not ABUSEIPDB_KEY or ABUSEIPDB_KEY == "your_abuseipdb_key_here":
        return {"score": "N/A", "isp": "Unknown", "country": "N/A", "status": "SKIPPED_NO_KEY"}

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip_str, "maxAgeInDays": "90"},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        result = {
            "score": data.get("abuseConfidenceScore", 0),
            "isp": data.get("isp", "Unknown"),
            "country": data.get("countryCode", "N/A"),
            "status": "ENRICHED",
        }
        cache["ips"][ip_str] = result
        return result
    except Exception as exc:
        return {"score": "ERR", "isp": str(exc)[:40], "country": "ERR", "status": "API_ERROR"}


def enrich_hash(sha256: str, cache: dict) -> dict:
    if sha256 in cache["hashes"]:
        return cache["hashes"][sha256]
    if not VIRUSTOTAL_KEY or VIRUSTOTAL_KEY == "your_virustotal_key_here":
        return {"malicious": "N/A", "total_engines": "N/A", "status": "SKIPPED_NO_KEY"}

    last_exc = None
    for attempt in range(1, 4):
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": VIRUSTOTAL_KEY},
                timeout=30,
            )
            time.sleep(16)  # Enforce VirusTotal free-tier rate limit (4 req/min)
            if resp.status_code == 404:
                result = {"malicious": 0, "total_engines": 0, "status": "NOT_FOUND_IN_VT"}
            else:
                resp.raise_for_status()
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                mal = stats.get("malicious", 0) + stats.get("suspicious", 0)
                total = sum(stats.values())
                result = {"malicious": mal, "total_engines": total, "status": "ENRICHED"}
            cache["hashes"][sha256] = result
            return result
        except Exception as exc:
            last_exc = exc
            print(f"[!] Attempt {attempt}/3 failed for {sha256[:12]}...: {exc}")
            time.sleep(3)

    return {"malicious": "ERR", "total_engines": str(last_exc)[:40], "status": "API_ERROR"}


def parse_logs():
    ip_counts = Counter()
    credentials = Counter()
    commands = []
    downloads = []
    attack_techniques = Counter()

    for cowrie_file in sorted(COWRIE_LOG.parent.glob("cowrie.json*")):
        for line in cowrie_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            eventid = ev.get("eventid", "")
            src_ip = ev.get("src_ip")
            if src_ip:
                ip_counts[src_ip] += 1

            if eventid in ("cowrie.login.failed", "cowrie.login.success"):
                user = ev.get("username", "")
                pw = ev.get("password", "")
                credentials[f"{user}:{pw}"] += 1
                attack_techniques["T1110.001 - Brute Force: Password Guessing"] += 1

            elif eventid == "cowrie.command.input":
                cmd = ev.get("input", "").strip()
                if cmd:
                    tid, tname = map_command_to_attack(cmd)
                    commands.append((src_ip, cmd, f"{tid} ({tname})"))
                    attack_techniques[f"{tid} - {tname}"] += 1

            elif eventid == "cowrie.session.file_download":
                shasum = ev.get("shasum")
                url = ev.get("url", "")
                if shasum:
                    downloads.append({"src_ip": src_ip, "url": url, "sha256": shasum})
                    attack_techniques["T1105 - Ingress Tool Transfer"] += 1

    if OPENCANARY_LOG.exists():
        for line in OPENCANARY_LOG.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            src_host = ev.get("src_host")
            if src_host:
                ip_counts[src_host] += 1
            logdata = ev.get("logdata", {})
            if "USERNAME" in logdata or "PASSWORD" in logdata:
                user = logdata.get("USERNAME", "")
                pw = logdata.get("PASSWORD", "")
                credentials[f"{user}:{pw}"] += 1
                attack_techniques["T1110.001 - Brute Force: Password Guessing"] += 1

    return ip_counts, credentials, commands, downloads, attack_techniques


def main():
    cache = load_cache()
    ip_counts, credentials, commands, downloads, attack_techniques = parse_logs()

    rows = []
    for ip, count in ip_counts.most_common():
        intel = enrich_ip(ip, cache)
        rows.append({
            "ioc_type": "IPv4",
            "indicator": ip,
            "event_count": count,
            "reputation_score": intel["score"],
            "isp_or_engines": intel["isp"],
            "country": intel["country"],
            "status": intel["status"],
        })

    seen_hashes = set()
    for item in downloads:
        h = item["sha256"]
        if h in seen_hashes:
            continue
        seen_hashes.add(h)
        vt = enrich_hash(h, cache)
        rows.append({
            "ioc_type": "SHA256",
            "indicator": h,
            "event_count": sum(1 for d in downloads if d["sha256"] == h),
            "reputation_score": f"{vt['malicious']}/{vt['total_engines']}" if vt["status"] == "ENRICHED" else vt["malicious"],
            "isp_or_engines": item["url"],
            "country": "N/A",
            "status": vt["status"],
        })

    save_cache(cache)

    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["ioc_type", "indicator", "event_count", "reputation_score", "isp_or_engines", "country", "status"],
        )
        writer.writeheader()
        writer.writerows(rows)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    md_lines = [
        "# Honeypot Threat Intelligence & Telemetry Summary",
        f"**Generated:** {now_str}",
        "",
        "## 1. Observed MITRE ATT&CK Techniques",
    ]
    for tech, cnt in attack_techniques.most_common():
        md_lines.append(f"- **{tech}**: {cnt} events")

    md_lines += ["", "## 2. Captured Credentials (`username:password`)"]
    for cred, cnt in credentials.most_common(15):
        md_lines.append(f"- `{cred}` ({cnt} attempts)")

    md_lines += ["", "## 3. Executed Shell Commands"]
    for src, cmd, mapping in commands:
        md_lines.append(f"- `{cmd}` — mapped to **{mapping}**")

    md_lines += ["", "## 4. Captured Payload Hashes (SHA-256)"]
    if downloads:
        for d in downloads:
            md_lines.append(f"- `{d['sha256']}` (Source URL: `{d['url']}`)")
    else:
        md_lines.append("- None captured")

    OUT_MD.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"[+] Wrote {len(rows)} enriched IOCs to {OUT_CSV}")
    print(f"[+] Wrote threat summary report to {OUT_MD}")


if __name__ == "__main__":
    main()
