# Threat Intelligence & Defensive Remediation Brief
**Project:** Autonomous Honeypot & Threat Intelligence Pipeline  
**Governance Frameworks:** MITRE ATT&CK Enterprise | ISO/IEC 27001:2022 | NIST CSF 2.0  

## 1. Executive Summary
To evaluate unauthorized reconnaissance, credential-guessing attacks, and post-exploitation payload staging against internet-exposed services, an isolated Docker-based deception stack (**Cowrie** SSH/Telnet on TCP/22 and TCP/23, and **OpenCanary** FTP/HTTP on TCP/21 and TCP/80) was deployed behind host firewall controls (`UFW`). Captured JSON telemetry across multiple sessions was ingested by an automated Python enrichment pipeline (`enrich_iocs.py` and `generate_report_stats.py`) integrating **AbuseIPDB** and **VirusTotal** with local caching (`ioc_cache.json`), mapping 23 observed adversary events to **MITRE ATT&CK** and actionable **ISO/IEC 27001:2022** and **NIST CSF 2.0** controls.

## 2. Observed Adversary TTPs & Key Indicators
1. **Credential Access (`T1110.001` — Brute Force: Password Guessing — 5 events):**
  - **Observation:** Credential probes targeted administrative and service accounts across all four decoy protocols: SSH (`root`), Telnet (`admin`), HTTP NAS portal (`admin`), and FTP (`ftpadmin`).
  - **Impact:** Weak or default passwords allow immediate interactive shell access or unauthorized file transfer takeover.
2. **Discovery (`T1082` — System Information Discovery, `T1033` — System Owner/User Discovery, `T1087.001` — Account Discovery: Local Account — 6 events):**
  - **Observation:** Immediately upon gaining SSH or Telnet shell access, sessions executed `uname -a`, `whoami`, `id`, and `cat /etc/passwd` to fingerprint kernel architecture, active user privileges, and valid local accounts.
3. **Execution & Malware Staging (`T1059.004` — Unix Shell, `T1105` — Ingress Tool Transfer — 12 events):**
  - **Observation:** Interactive sessions attempted to stage external files via `wget` and set executable permissions (`chmod +x`). Cowrie intercepted and quarantined both artifacts without execution:
    - **Malicious Test Signature (`63/73` VirusTotal detections):** `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` (`https://secure.eicar.org/eicar.com`)
    - **Unclassified Payload (`0/75` VirusTotal detections):** `25ddf2c883e0d1958ea971d279a7e4f0fd446724ee3db7db19dadabd4a62e484` (`http://example.com/payload.sh`)

## 3. MITRE ATT&CK to ISO/IEC 27001:2022 & NIST CSF 2.0 Control Mapping

| ATT&CK ID | Technique | Engineering & Governance Remediation | ISO/IEC 27001:2022 | NIST CSF 2.0 |
| :--- | :--- | :--- | :--- | :--- |
| **T1110.001** | Password Guessing | Enforce key-based SSH (`PasswordAuthentication no`), disable Telnet/plaintext FTP, disable direct root login (`PermitRootLogin no`), enforce MFA on web portals, and deploy Fail2Ban. | **A.5.17** Authentication information<br>**A.8.2** Privileged access rights<br>**A.8.5** Secure authentication | **PR.AA-01**, **PR.AA-03** |
| **T1082** | System Information Discovery | Suppress OS kernel and HTTP/FTP service version banners (`DebianBanner no`, `ServerTokens Prod`) to hinder automated vulnerability fingerprinting. | **A.8.8** Management of technical vulnerabilities<br>**A.8.9** Configuration management<br>**A.8.27** Secure system architecture and engineering principles | **PR.PS-01** |
| **T1033 / T1087.001** | User & Local Account Discovery | Enforce least-privilege RBAC, restrict SUID binaries, and configure `auditd` rules to alert on unauthorized reads of `/etc/passwd` and `/etc/shadow`. | **A.8.2** Privileged access rights<br>**A.8.3** Information access restriction<br>**A.8.18** Use of privileged utility programs | **PR.AA-05**, **DE.CM-03** |
| **T1059.004** | Unix Shell Execution | Restrict non-human service accounts to `/usr/sbin/nologin` and forward `auditd` `execve` logs to centralized SIEM monitoring. | **A.8.3** Information access restriction<br>**A.8.15** Logging<br>**A.8.16** Monitoring activities | **DE.CM-01**, **DE.CM-09** |
| **T1105** | Ingress Tool Transfer | Implement default-deny outbound egress firewall filtering (allow only approved update endpoints on TCP/443) and mount `/tmp` and `/var/tmp` with `noexec`. | **A.8.7** Protection against malware<br>**A.8.19** Installation of software on operational systems<br>**A.8.20** Networks security<br>**A.8.22** Segregation of networks | **PR.IR-01**, **DE.AE-02** |

## 4. Prioritized Remediation Roadmap
1. **Immediate (0–7 Days):** Disable SSH password authentication across all Linux hosts, decommission legacy plaintext Telnet/FTP services in favor of SSH/SFTP, restrict management access to a bastion/VPN IP, and enable `Fail2Ban`.
2. **Short-Term (7–30 Days):** Apply default-deny egress firewall rules on production subnets so compromised servers cannot download external payloads (`T1105`) or establish outbound Command-and-Control (C2) sessions.
3. **Ongoing (Continuous):** Automate IOC ingestion from perimeter/deception sensors into SIEM/EDR blocklists and review privilege/configuration baselines quarterly against ISO/IEC 27001 Annex A controls.
