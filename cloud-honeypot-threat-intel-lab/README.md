# Autonomous Cloud Honeypot & Threat Intelligence Pipeline

An isolated, multi-protocol deception and automated threat-intelligence pipeline built with Docker, Python, **AbuseIPDB**, and **VirusTotal**, mapping captured adversary telemetry to **MITRE ATT&CK Enterprise**, **ISO/IEC 27001:2022**, and **NIST CSF 2.0**.

## Architecture & Isolation Controls
* **Network & Host Isolation:** Deployed inside an isolated Ubuntu virtual machine behind `UFW` host firewall rules (`scripts/firewall_setup.sh`) restricting ingress strictly to administrative SSH (`TCP/22222`) and decoy ports (`TCP/21, 22, 23, 80`).
* **Deception Stack (`docker-compose.yml`):**
  * **Cowrie:** Medium-interaction SSH (`TCP/22`) and Telnet (`TCP/23`) honeypot capturing brute-force credentials, interactive shell sessions, and `wget`/`curl` malware staging attempts without executing payloads.
  * **OpenCanary:** Low-interaction FTP (`TCP/21`) and HTTP NAS login portal (`TCP/80`) decoy configured via `configs/opencanary.conf.example`.
* **Automated Enrichment & Analytics (`scripts/`):**
  * `enrich_iocs.py`: Parses Cowrie and OpenCanary JSON logs, deduplicates indicators using local JSON caching, queries **AbuseIPDB** and **VirusTotal** v3 APIs, and exports normalized telemetry to `sample_outputs/enriched_iocs.csv`.
  * `generate_report_stats.py`: Aggregates targeted credentials, shell commands, and MITRE ATT&CK TTP counts into `sample_outputs/top_credentials_and_commands.md` and `sample_outputs/threat_summary.md`.

## Key Findings (23 Mapped Events)
* **Credential Access (`T1110.001` — 5 events):** Brute-force probes targeting `root` (SSH), `admin` (Telnet & HTTP NAS portal), and `ftpadmin` (FTP).
* **Discovery (`T1082`, `T1033`, `T1087.001` — 6 events):** Post-authentication host enumeration via `uname -a`, `whoami`, `id`, and `cat /etc/passwd`.
* **Execution & Malware Staging (`T1059.004`, `T1105` — 12 events):** Interactive shell commands attempting to download and `chmod +x` external artifacts, including the EICAR test signature (`63/73` VirusTotal detections, SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`) and an unclassified script (`0/75` detections, SHA-256 `25ddf2c883e0d1958ea971d279a7e4f0fd446724ee3db7db19dadabd4a62e484`).

## Repository Structure

    cloud-honeypot-threat-intel-lab/
    ├── configs/
    │   └── opencanary.conf.example                # Sanitized OpenCanary service configuration
    ├── docs/
    │   └── Threat_Intel_and_Remediation_Brief.md  # Executive brief & ISO 27001:2022 / NIST CSF 2.0 mapping
    ├── sample_outputs/
    │   ├── enriched_iocs.csv                      # Enriched IP & SHA-256 hash indicators
    │   ├── threat_summary.md                      # Automated TTP & IOC summary report
    │   └── top_credentials_and_commands.md        # Top targeted usernames, passwords & shell commands
    ├── scripts/
    │   ├── enrich_iocs.py                         # Log parser & AbuseIPDB/VirusTotal enrichment engine
    │   ├── firewall_setup.sh                      # UFW host firewall hardening script
    │   └── generate_report_stats.py               # Telemetry statistics & report generator
    ├── .env.example                               # Environment variable template for API keys
    ├── .gitignore                                 # Excludes secrets (.env), .venv/, and raw logs (data/)
    ├── docker-compose.yml                         # Multi-container Cowrie & OpenCanary deployment
    └── requirements.txt                           # Python dependencies

## Quick Reproduction
1. Copy `.env.example` to `.env` and add your `ABUSEIPDB_API_KEY` and `VIRUSTOTAL_API_KEY`.
2. Copy `configs/opencanary.conf.example` to `configs/opencanary.conf` and start the containers with `docker compose up -d`.
3. Install Python dependencies (`pip install -r requirements.txt`) and run `python3 scripts/enrich_iocs.py` followed by `python3 scripts/generate_report_stats.py`.
