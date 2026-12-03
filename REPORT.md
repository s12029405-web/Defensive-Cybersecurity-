# Project Report: Scanning and Analyzing External Exposure of the An-Najah University Domain with SpiderFoot, Mapped to MITRE ATT&CK

**Student:** `<Student name>`:hala Adu hamra  | **Supervisor:Jehad M Hamamreh| **Course:Amain
**Target:** `najah.edu` | **Method:** passive OSINT


## 1. Introduction

Public information about an organisation's domain (subdomains, DNS, certificates, registration data, email addresses) can be collected by an attacker without touching the organisation's systems. This project evaluates how much such information is exposed for a university domain and how it maps to attacker behaviour in the MITRE ATT&CK framework.

### Objectives
- Evaluate the effectiveness of defensive measures protecting university infrastructure.
- Learn and apply a standard framework (MITRE ATT&CK).
- Use SpiderFoot to map the digital footprint of the university domain.
- Map OSINT reconnaissance output to ATT&CK techniques.

### Motivation
- Exposed OSINT data increases the risk of targeted attacks on university websites.
- A structured methodology is needed to connect exposed data to attack scenarios.
- Combining OSINT with ATT&CK gives a fuller picture of the attack surface.

## 2. Background

### 2.1 MITRE ATT&CK
A globally accessible knowledge base of adversary tactics and techniques based on real-world observation. Core components: **Tactics** (the goal), **Techniques** (the method), **Procedures** (the implementation), **Mitigations** (prevention) and **Detection**. The project references the Enterprise matrix: <https://attack.mitre.org/matrices/enterprise/macos/>.

Tactics: Reconnaissance, Initial Access, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Exfiltration, Impact.

![ATT&CK matrix](docs/images/slide05_attack_matrix.png)

### 2.2 SpiderFoot
An open-source, automated OSINT tool (Community Edition) with a web interface and dozens of modules. It is passive: it does not directly attack target systems. Data types include subdomains, IP/DNS, WHOIS, SSL/TLS, email, HTTP headers and ASN.

![SpiderFoot](docs/images/slide06_spiderfoot.png)

## 3. Problem Statement

Assess the exposure of An-Najah University's academic domain to external threats and identify exposed information and weaknesses an attacker could exploit. Research questions:

1. What public OSINT information exists about the domain?
2. Which exposed services or servers could be an entry point?
3. Are there expired or weak SSL/TLS certificates?
4. Are there exposed email addresses usable for phishing?
5. How do findings map to ATT&CK tactics and techniques?

![Problem statement](docs/images/slide08_problem.png)

## 4. Methodology

### Scan plan
1. **Target definition**: enter the domain in SpiderFoot.
2. **Module selection**: enable the reconnaissance modules.
3. **Run the scan**: passive OSINT collection.
4. **Monitor** until completion.
5. **Export** results (CSV/JSON).
6. **Analyse and classify**: map each output to ATT&CK.

![Workflow](docs/images/slide09_workflow.png)

### Modules used

| # | Module | Purpose |
|---|---|---|
| 1 | `sfp_dnsresolve` | Resolve domains to IP addresses |
| 2 | `sfp_whois` | Extract WHOIS registration data |
| 3 | `sfp_subdomains` | Discover exposed subdomains |
| 4 | `sfp_asn` | Identify the Autonomous System and provider |
| 5 | `sfp_httpheaders` | Analyse response headers and technologies |
| 6 | `sfp_sslcert` | Inspect SSL/TLS certificates and expiry |
| 7 | `sfp_email` | Collect email addresses tied to the domain |

![Modules](docs/images/slide07_modules.png)

## 5. Results and Security Analysis

| Module | Finding | Security analysis |
|---|---|---|
| `sfp_subdomains` | 5 subdomains | Expands potential attack surface |
| `sfp_dnsresolve` | IP addresses (Cloudflare) | Hinders direct targeting |
| `sfp_httpheaders` / `sfp_urlscan` | Cloudflare / technologies | Hides real server infrastructure |
| `sfp_sslcert` | SSL/TLS certificate data | Reveals domains and certificate issuers |
| `sfp_whois` | Domain registration data | Administrative and technical information |
| `sfp_email` | 3 external email addresses | Potential spearphishing targets |
| `sfp_asn` | AS13335 | Identifies cloud hosting infrastructure |

Overall, the outputs support the **Reconnaissance** phase: gathering technical and human information that enables infrastructure **Discovery** and prepares **Initial Access** through phishing or exploitation of exposed servers.

### 5.1 Subdomains (`sfp_subdomains`)
Raw RIR/API data revealed university subdomains plus profile data tied to an individual. Classified under Reconnaissance (T1589 / T1590): linking infrastructure with human data raises spearphishing risk.

![Raw RIR/API data](docs/images/slide11_raw_rir_api.png)

### 5.2 DNS resolution (`sfp_dnsresolve`)
Revealed university subdomains and unrelated external sites sharing the same IP, a natural result of shared Cloudflare hosting. Reconnaissance, T1590.002.

![DNS resolve](docs/images/slide12_dnsresolve.png)

### 5.3 HTTP headers / URLScan (`sfp_httpheaders`, `sfp_urlscan`)
`www.najah.edu` is served through **Cloudflare** (server: cloudflare, IP 104.20.24.24, TLS issuer WE1, HTTP 200). Hiding the origin complicates reconnaissance and direct access. The deck classifies this as Defense Evasion (T1562); see the review notes in section 7.

![HTTP headers / urlscan](docs/images/slide13_httpheaders_urlscan.png)

### 5.4 WHOIS (`sfp_whois`)
Administrative and geographic registration data and administrative contact were exposed. Reconnaissance, T1590 / T1589; usable for social engineering and spearphishing.

### 5.5 SSL/TLS certificates (`sfp_sslcert`)
Certificate data allows discovery of subdomains and issuing authorities without interacting with servers. Reconnaissance, T1592.004.

![SSL cert](docs/images/slide15_sslcert.png)

### 5.6 Email addresses (`sfp_email`)
Three external addresses (e.g. registrar abuse contacts at SafeNames, MarkMonitor, Cloudflare) came from WHOIS records of associated domains. They belong to external registrars/hosting providers and **do not expose university staff data**. Reconnaissance, T1589.002.

![Emails](docs/images/slide16_email.png)

### 5.7 ASN (`sfp_asn`)
The domain is associated with **AS13335** and network range **2606:4700:10::/44**, both Cloudflare. This reflects the protection network, not the university's origin servers. Reconnaissance, T1590.005.

![ASN 1](docs/images/slide17_asn_1.png)
![ASN 2](docs/images/slide17_asn_2.png)

## 6. Mapping SpiderFoot to MITRE ATT&CK

| Tactic | ID | Technique | SpiderFoot finding |
|---|---|---|---|
| Reconnaissance | T1590 | Gather Victim Network Information | Discovered subdomains |
| Reconnaissance | T1592 | Gather Victim Host Information | HTTP headers revealing technologies |
| Defense Evasion | T1562 | Impair Defenses (hiding infrastructure) | Cloudflare protection |
| Reconnaissance | T1589 | Gather Victim Identity Information | Associated email addresses |
| Reconnaissance | T1592 | Gather Victim Host Information | Administrative WHOIS data |

Mapping translates raw findings into a common security language, helps prioritise risk by technique, and links to documented ATT&CK mitigations. The full table is in [`data/mitre_mapping.csv`](data/mitre_mapping.csv).

## 7. Review notes (verify before final submission)

These points were noticed while converting the deck to this report; they are worth checking against the ATT&CK site and your raw scan data.

1. **Subdomain evidence.** The screenshot on the "sfp_subdomains" slide (`slide11_mx_records.png`) shows five *Email Gateway (DNS MX) records* (Google `aspmx` hosts), not subdomains. Confirm the "5 subdomains" count, or relabel it as five MX records. Subdomains are visible in the raw-data screenshot (e.g. `lrc`, `career`, `eng`, `staff`, `cms`, `research-portal` `.najah.edu`).
2. **WHOIS screenshot.** The WHOIS slide reuses the same image as the HTTP-headers slide. Add the real `sfp_whois` screenshot.
3. **Technique IDs.** Check the IDs on attack.mitre.org: T1592.004 is *Client Configurations* (certificate-based discovery is usually T1596.003 *Digital Certificates*); T1590.001 is *Domain Properties*, T1590.002 *DNS*, T1590.005 *IP Addresses*.
4. **Cloudflare ≠ Defense Evasion.** T1562 (Impair Defenses) describes an attacker disabling defences. A defender's use of a CDN is better described as a *mitigation* (reducing exposure of origin servers) than as an attacker technique.
5. **Matrix choice.** Reconnaissance techniques live in the PRE matrix; the macOS Enterprise matrix does not include a Reconnaissance column. Consider citing the PRE matrix: <https://attack.mitre.org/matrices/enterprise/pre/>.
6. **Personal data.** The raw-data screenshots may contain a private individual's profile data. Redact it before publishing the repository publicly.

## 8. Proposed Mitigations

| Mitigation | Technique |
|---|---|
| Enable WHOIS privacy, restrict DNS records, use a CDN | T1590 |
| Minimise HTTP header information; hide server versions | T1592 |
| Automatically renew SSL/TLS certificates; use trusted certificates | T1592.004 |
| Security awareness training and Multi-Factor Authentication | T1589 |
| Remove unused subdomains; deploy a Web Application Firewall | T1590.002 |
| Authentication and authorisation controls | T1589 |

The emphasis is on **reducing the attack surface** rather than fixing vulnerabilities after exploitation.

## 9. Conclusion and Lessons Learned

- Applied SpiderFoot and selected appropriate reconnaissance modules for the target.
- MITRE ATT&CK serves as a unified reference for risk analysis.
- OSINT outputs can be mapped systematically to attack techniques.
- Defensive security starts with understanding and reducing the attack surface.

### Future recommendations
- Run periodic scans (monthly, quarterly, annually) to track changes.
- Feed reconnaissance findings into detection/prevention systems (IDS/IPS).
- Extend the study to internal server systems.

## 10. References

1. MITRE ATT&CK Enterprise Matrix: https://attack.mitre.org/matrices/enterprise/macos/
2. SpiderFoot documentation: https://www.spiderfoot.net
3. SpiderFoot on GitHub: https://github.com/smicallef/spiderfoot
4. NIST Cybersecurity Framework (CSF)
5. OWASP Web Security Testing Guide (WSTG)
6. Cloudflare documentation: https://developers.cloudflare.com/
7. An-Najah National University: https://najah.edu
