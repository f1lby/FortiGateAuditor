# FortiGate Auditor

![Version](https://img.shields.io/badge/version-1.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-informational)
![Licence](https://img.shields.io/badge/licence-CC0%201.0-lightgrey)

**FortiGate Auditor** is a free Windows desktop app that checks FortiGate (FortiOS) configuration backups for
security weaknesses and explains how to fix each one.

Open one or more `.conf` backups, click **Run audit**, and get a prioritised list of findings. Each finding
has a plain-language description, the risk, step-by-step remediation with CLI examples, and links to the
relevant Fortinet documentation and PSIRT advisories. Export the results as a Word, PDF or HTML report for
a client or change board, or as CSV/JSON for your own tools.

> **Your configurations never leave your computer.** FortiGate Auditor works entirely offline: it does
> not upload, send or collect anything.

<!-- Add a screenshot here, e.g. ![FortiGate Auditor](docs/screenshot.png) -->

---

## Contents

- [Features](#features)
- [Download and run](#download-and-run)
- [Getting a configuration backup](#getting-a-configuration-backup)
- [Using the app](#using-the-app)
- [Reports](#reports)
- [What is checked](#what-is-checked)
- [Command line](#command-line)
- [Building from source](#building-from-source)
- [Limitations](#limitations)
- [Licence](#licence)

---

## Features

- **58 security checks** across firmware, administrative access, encryption, interfaces, firewall policies,
  VIPs, SSL-VPN, IPsec, SNMP, logging, NTP, FortiGuard updates and local users.
- **Five severity levels** (Critical, High, Medium, Low, Info) with colour coding and one-click filters.
- **Explanations for every finding:** a short summary, a detailed description, the risk, and remediation
  with FortiOS CLI examples.
- **Links to Fortinet resources:** admin guides, hardening guides, community technical tips and PSIRT
  advisories for well-known vulnerabilities.
- **Multi-device and multi-VDOM:** audit many backups at once; VDOM configurations are understood.
- **Reports in six formats:** HTML, Word (.docx), PDF, CSV (Excel), JSON and plain text.
- **Search and filter** findings, then export only what you are looking at.
- **Single portable .exe:** no installer, no Python, no admin rights needed.

## Download and run

1. Download `FortiGateAuditor.exe` from the [latest release](../../releases/latest).
2. Double-click it. A splash screen shows for two seconds, then the app opens.

**Requirements:** Windows 10 or 11 (64-bit). PDF export uses Microsoft Edge, which is built into Windows
(Google Chrome is used if Edge is missing). Microsoft Word is only needed to *open* Word reports.

> **Windows SmartScreen warning:** the .exe is not code-signed, so Windows may show *"Windows protected your
> PC"* the first time it runs. Click **More info â†’ Run anyway** if you trust the download. You can check
> the file has not been altered by comparing its SHA-256 hash with the one published on the release page:
>
> ```powershell
> Get-FileHash .\FortiGateAuditor.exe -Algorithm SHA256
> ```

## Getting a configuration backup

FortiGate Auditor reads the plain-text configuration file a FortiGate produces when you back it up.

- **GUI:** click your admin name (top right) â†’ **Configuration â†’ Backup**, choose **Local PC**, and leave
  **Encryption** turned off. Encrypted backups cannot be read.
- **CLI:** run `show full-configuration` and save the output to a `.conf` file. This gives the most accurate
  results, because a normal backup leaves out settings that are at their default value.

> NOTE **Backups are sensitive.** They contain password hashes, pre-shared keys, certificates and your network
> design. Store them securely, share reports rather than raw backups, and delete copies you no longer need.

## Using the app

1. **Add filesâ€¦** or **Add folderâ€¦** to choose backups (`.conf` / `.cfg`). You can also drag files onto
   the .exe icon to open and audit them straight away.
2. Click **Run audit** (or press **F5**).
3. Click a finding to see its details:
   - **At a glance:** a one-line description, risk and remediation.
   - **On this device:** the device, where in the configuration the issue is, and the evidence found.
   - **Description, Risk, Remediation:** the full explanation, with CLI examples.
   - **More information (Fortinet):** clickable links to Fortinet documentation and advisories.
4. Use the coloured severity buttons and the search box to narrow the list.
5. Choose **Export report** to save the findings shown, or **Copy finding** to copy one finding to the
   clipboard.

| Shortcut | Action |
|---|---|
| `Ctrl+O` | Add files |
| `F5` | Run audit |
| `Ctrl+F` | Search findings |
| `Ctrl+E` | Export report |
| `Delete` | Remove the selected file (in the file list) |

## Reports

Every report contains only the findings currently shown, so you can filter first (for example, Critical
and High only) and then export.

| Format | Best for | Contents |
|---|---|---|
| **Word (.docx)** | Client reports you want to edit or brand | Overview of all devices, a summary table per device, then a detailed section per finding with CLI examples and clickable links. Page numbers in the footer. |
| **PDF** | Sharing a finished, read-only report | The same layout as the HTML report, on A4 pages. |
| **HTML** | Viewing in a browser or attaching to a ticket | A single self-contained file with links from the summary to each finding. |
| **CSV** | Excel, trackers and remediation plans | One row per finding with every field, including the reference links. |
| **JSON** | Scripts and other tools | All findings and device details in a structured form. |
| **Text** | Quick notes or email | A plain-text version of the full report. |

## What is checked

| Area | IDs | Examples |
|---|---|---|
| Firmware | GEN-001 â€“ 003 | Out-of-support FortiOS branch (older than 7.2), reminder to confirm patch level |
| System settings | GLB-001 â€“ 011 | Strong crypto disabled, legacy TLS, weak lockout, maintainer account, no login banner |
| Password policy | PWD-001 â€“ 002 | No admin password policy, short minimum length |
| Administrators | ADM-001 â€“ 005 | No trusted hosts, no MFA, default `admin` name, empty passwords |
| Interfaces | IF-001 â€“ 003 | HTTP/Telnet admin, admin access or ping on internet-facing interfaces |
| SNMP | SNMP-001 â€“ 006 | Default communities, SNMPv1/v2c, SNMPv3 without authentication or encryption |
| Time and updates | NTP-001, UPD-001 | NTP sync disabled, scheduled FortiGuard updates off |
| Logging | LOG-001 â€“ 003 | No remote logging, unencrypted syslog, implicit deny not logged |
| SSL-VPN | SSLVPN-001 â€“ 005 | SSL-VPN enabled, legacy TLS, factory certificate, weak ciphers, long idle timeout |
| IPsec VPN | IPSEC-001 â€“ 007 | Weak proposals and DH groups, IKEv1 aggressive mode with PSK, PFS disabled |
| Local users | USR-001 | Local VPN/firewall users without MFA |
| Firewall policies | POL-001 â€“ 008 | Any-to-any rules, ALL services, logging off, no security profiles, disabled rules |
| Virtual IPs | VIP-001 â€“ 002 | VIPs forwarding all ports, RDP/SMB/SSH/databases published to the internet |

<details>
<summary><strong>Full list of checks</strong></summary>

| ID | Check |
|---|---|
| GEN-001 | Firmware version not found |
| GEN-002 | FortiOS branch may be out of support |
| GEN-003 | Confirm firmware is fully patched |
| GLB-001 | Long admin idle timeout |
| GLB-002 | Strong cryptography disabled |
| GLB-003 | Legacy TLS allowed on the admin GUI |
| GLB-004 | Legacy TLS minimum version |
| GLB-005 | HTTP admin is not redirected to HTTPS |
| GLB-006 | Weak admin lockout settings |
| GLB-007 | Maintainer account enabled |
| GLB-008 | No pre-login warning banner |
| GLB-009 | Private data encryption disabled |
| GLB-010 | Static-key ciphers allowed |
| GLB-011 | Admin services on default ports |
| PWD-001 | Admin password policy not enforced |
| PWD-002 | Short minimum password length |
| ADM-001 | Admin login allowed from any address |
| ADM-002 | Admin account without MFA |
| ADM-003 | Admin account may have no password |
| ADM-004 | Default 'admin' account name in use |
| ADM-005 | Admin MFA depends on remote server |
| IF-001 | Cleartext admin protocol enabled |
| IF-002 | Admin access on an internet-facing interface |
| IF-003 | Ping allowed on an internet-facing interface |
| SNMP-001 | Default or guessable SNMP community |
| SNMP-002 | SNMP community not restricted to hosts |
| SNMP-003 | SNMPv1/v2c in use |
| SNMP-004 | SNMPv3 user without authentication |
| SNMP-005 | Weak SNMPv3 algorithms |
| SNMP-006 | SNMPv3 user without encryption |
| NTP-001 | NTP synchronisation disabled |
| UPD-001 | Scheduled FortiGuard updates disabled |
| LOG-001 | No remote logging configured |
| LOG-002 | Syslog sent unencrypted |
| LOG-003 | Implicit deny traffic not logged |
| SSLVPN-001 | SSL-VPN enabled |
| SSLVPN-002 | SSL-VPN allows legacy TLS |
| SSLVPN-003 | SSL-VPN uses the factory certificate |
| SSLVPN-004 | SSL-VPN allows weak ciphers |
| SSLVPN-005 | Long SSL-VPN idle timeout |
| IPSEC-001 | Weak IKE phase 1 proposals |
| IPSEC-002 | Weak Diffie-Hellman groups (phase 1) |
| IPSEC-003 | IKEv1 aggressive mode with pre-shared key |
| IPSEC-004 | IKEv1 in use |
| IPSEC-005 | Weak IPsec phase 2 proposals |
| IPSEC-006 | Perfect forward secrecy disabled |
| IPSEC-007 | Weak Diffie-Hellman groups (phase 2) |
| USR-001 | Local users without MFA |
| POL-001 | Any-to-any allow policy |
| POL-002 | All services allowed from any internet source |
| POL-003 | Policy allows ALL services |
| POL-004 | Policy allows any source to any destination |
| POL-005 | Logging disabled on allow policy |
| POL-006 | Internet traffic without security profiles |
| POL-007 | Policy uses the 'any' interface |
| POL-008 | Disabled policies present |
| VIP-001 | VIP forwards all ports |
| VIP-002 | Sensitive service published to the internet |

</details>
