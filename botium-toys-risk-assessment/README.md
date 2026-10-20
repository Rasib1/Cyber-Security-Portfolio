# Security Audit & Risk Assessment: Botium Toys

## Executive Summary
This project represents an internal security audit conducted for **Botium Toys**, a retail company operating physical and online storefronts. The audit evaluates the organization's current IT assets, security control implementations, risk management posture, and compliance with major regulatory frameworks including **NIST CSF**, **PCI DSS**, **GDPR**, and **SOC (Type 1 & Type 2)**.

- **Audit Risk Score:** `8 / 10` (High Risk)
- **Primary Risk Driver:** Inadequate asset management, missing access controls, lack of data encryption, and non-compliance with credit card data security regulations.

---

## Scope & Objectives
- **Scope:** The entire security program at Botium Toys, encompassing employee end-user devices, internal networks, data retention systems, legacy software, and physical retail/warehouse facilities.
- **Goals:** 
  1. Identify and assess existing IT and physical assets.
  2. Complete a controls and compliance checklist to evaluate security maturity.
  3. Determine required best practices and provide actionable risk mitigation recommendations to management.

---

## Key Audit Findings

### 1. Security Controls Assessment
- **Strengths (Controls in Place):** 
  * Firewalls configured with defined security rules.
  * Antivirus software installed and regularly monitored.
  * Robust physical security controls (sufficient locks, CCTV surveillance, fire detection/prevention systems).
  * System availability and data integrity controls successfully integrated.
  * Established 72-hour E.U. customer breach notification process and documented privacy procedures.
- **Deficiencies (Controls Missing):**
  * **Access Management:** Absence of Least Privilege and Separation of Duties; all employees possess blanket access to internally stored data, PII/SPII, and cardholder data.
  * **Data Protection:** No encryption mechanisms deployed for customer credit card information at rest or in transit locally.
  * **Business Continuity:** Complete absence of disaster recovery plans and critical data backups.
  * **Authentication:** Nominal password policies lacking centralized management systems.
  * **System Monitoring:** Legacy system maintenance is performed ad-hoc without regular schedules or clear intervention protocols.
  * **Threat Detection:** No Intrusion Detection System (IDS) installed.

### 2. Compliance Framework Evaluation
- **PCI DSS (Non-Compliant):** Fails because cardholder data is unencrypted, accessible by all employees, and lacks secure environment configurations.
- **GDPR (Partially Compliant):** Maintains breach notification protocols and privacy processes, but fails data privacy/security standards and asset classification.
- **SOC 1 & SOC 2 (Partially Compliant):** Data integrity and availability controls are implemented, but user access policies and PII confidentiality fail baseline requirements.

---

## Recommended Remediation Roadmap

### Priority 1: High-Risk Mitigations (Immediate Implementation Required)
1. **Enforce Access Control Principles:** Implement Role-Based Access Control (RBAC) to enforce Least Privilege and Separation of Duties, restricting sensitive customer data and cardholder info to authorized personnel only.
2. **Deploy Encryption:** Integrate robust data encryption procedures across all credit card transaction touchpoints and local storage environments.
3. **Establish Business Continuity & Backups:** Draft and test an enterprise Disaster Recovery Plan (DRP) and set up routine, secure critical data backups.
4. **Install Network Monitoring:** Deploy an Intrusion Detection System (IDS) to actively monitor internal network traffic for threats.
5. **Centralized Password Management:** Upgrade password complexity rules and deploy a centralized manager to enforce compliance.

### Priority 2: Medium-Risk Mitigations (Short-Term)
1. **Schedule Legacy Maintenance:** Establish a formal, routine calendar and documented procedures for monitoring and intervening on legacy systems.
2. **Asset Classification:** Formally classify and inventory all organizational assets to mitigate business continuity impacts.

---

## Repository Artifacts
- `docs/Botium_Toys_Scenario.pdf` — Background scenario and organizational context.
- `docs/Scope_Goals_Risk_Assessment.pdf` — Audit scope, asset inventory, and risk evaluation.
- `docs/Controls_Compliance_Checklist.pdf` — Completed audit controls assessment, compliance framework checklist, and recommendations.
