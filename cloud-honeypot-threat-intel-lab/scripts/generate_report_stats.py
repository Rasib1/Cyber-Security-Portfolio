#!/usr/bin/env python3
"""
Aggregates honeypot telemetry statistics (top IPs, credentials, command chains,
and MITRE ATT&CK technique distribution) into a structured Markdown report.
"""

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

COWRIE_LOG = Path("data/cowrie/logs/cowrie.json")
OPENCANARY_LOG = Path("data/opencanary/opencanary.log")
OUT_REPORT = Path("sample_outputs/top_credentials_and_commands.md")


def classify_command(cmd: str) -> str:
    c = cmd.strip().lower()
    tokens = c.split()
    first = tokens[0] if tokens else ""
    if any(k in c for k in ("wget ", "curl ", "tftp ", "scp ")):
        return "T1105 - Ingress Tool Transfer"
    if any(k in c for k in ("uname", "lscpu", "arch", "cat /proc/cpuinfo", "lsb_release")):
        return "T1082 - System Information Discovery"
    if first in ("whoami", "id", "w", "who"):
        return "T1033 - System Owner/User Discovery"
    if "/etc/passwd" in c or "/etc/shadow" in c:
        return "T1087.001 - Account Discovery: Local Account"
    return "T1059.004 - Command and Scripting Interpreter: Unix Shell"


def main():
    src_ips = Counter()
    usernames = Counter()
    passwords = Counter()
    cred_pairs = Counter()
    sessions = defaultdict(list)
    ttp_counts = Counter()
    protocol_counts = Counter()

    for cowrie_file in sorted(COWRIE_LOG.parent.glob("cowrie.json*")):
        for line in cowrie_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            eventid = ev.get("eventid", "")
            ip = ev.get("src_ip")
            proto = ev.get("protocol", "ssh").upper()
            sid = ev.get("session", "unknown")

            if ip:
                src_ips[ip] += 1
            if eventid == "cowrie.session.connect":
                protocol_counts[f"Cowrie ({proto})"] += 1
            elif eventid in ("cowrie.login.failed", "cowrie.login.success"):
                u = ev.get("username", "")
                p = ev.get("password", "")
                usernames[u] += 1
                passwords[p] += 1
                cred_pairs[f"{u}:{p}"] += 1
                ttp_counts["T1110.001 - Brute Force: Password Guessing"] += 1
            elif eventid == "cowrie.command.input":
                cmd = ev.get("input", "").strip()
                if cmd:
                    sessions[sid].append(cmd)
                    ttp_counts[classify_command(cmd)] += 1
            elif eventid == "cowrie.session.file_download":
                ttp_counts["T1105 - Ingress Tool Transfer"] += 1

    if OPENCANARY_LOG.exists():
        for line in OPENCANARY_LOG.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            ip = ev.get("src_host")
            logtype = ev.get("logtype")
            logdata = ev.get("logdata", {})
            if ip:
                src_ips[ip] += 1
            if logtype in (2000, 2001):
                protocol_counts["OpenCanary (FTP)"] += 1
            elif logtype in (3000, 3001):
                protocol_counts["OpenCanary (HTTP)"] += 1
            if "USERNAME" in logdata or "PASSWORD" in logdata:
                u = logdata.get("USERNAME", "")
                p = logdata.get("PASSWORD", "")
                usernames[u] += 1
                passwords[p] += 1
                cred_pairs[f"{u}:{p}"] += 1
                ttp_counts["T1110.001 - Brute Force: Password Guessing"] += 1

    total_ttps = sum(ttp_counts.values()) or 1
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# Observed Adversary Patterns: Credentials, Commands & MITRE ATT&CK Breakdown",
        f"**Generated:** {now_str}",
        "",
        "## 1. Service & Protocol Exposure Breakdown",
    ]
    for svc, cnt in protocol_counts.most_common():
        lines.append(f"- **{svc}**: {cnt} connection/interaction events")

    lines += ["", "## 2. MITRE ATT&CK Technique Distribution"]
    for ttp, cnt in ttp_counts.most_common():
        pct = (cnt / total_ttps) * 100
        lines.append(f"- **{ttp}**: {cnt} events ({pct:.1f}%)")

    lines += ["", "## 3. Top Targeted Usernames & Credential Pairs"]
    lines.append("### Top Usernames")
    for u, cnt in usernames.most_common(10):
        lines.append(f"- `{u}` ({cnt} attempts)")
    lines.append("\n### Top Credential Pairs (`username:password`)")
    for pair, cnt in cred_pairs.most_common(15):
        lines.append(f"- `{pair}` ({cnt} attempts)")

    lines += ["", "## 4. Post-Login Session Command Sequences"]
    for sid, cmds in sessions.items():
        lines.append(f"### Session `{sid}`")
        for idx, c in enumerate(cmds, 1):
            lines.append(f"{idx}. `{c}`")

    OUT_REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[+] Wrote aggregated adversary analytics to {OUT_REPORT}")


if __name__ == "__main__":
    main()
