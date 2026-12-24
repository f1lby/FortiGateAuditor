"""
fortigate_kb.py - Knowledge base for fortigate_audit.py.

For every check ID: a one-line description, risk and remediation (for summaries and tables),
a detailed description, risk and remediation (with CLI examples), and references to Fortinet
documentation. Reference topics are defined once in REFS and cited by key.

CLI examples are illustrative: adapt names, addresses and interfaces to the device, and test
changes in a maintenance window. Syntax can differ slightly between FortiOS versions.
"""
from __future__ import annotations

# Reference topics -> list of (title, url). Each URL was checked (HTTP 200, on-topic title) in December 2026.
# Fortinet reorganises its documentation from time to time; re-check links before publishing a report.
DOCS = "https://docs.fortinet.com/document/fortigate"
COMMUNITY = "https://community.fortinet.com/fortigate-3"
PSIRT = "https://www.fortiguard.com/psirt"

REFS: dict[str, list[tuple[str, str]]] = {
    "hardening": [
        ("FortiOS 7.6 Best Practices: Hardening", f"{DOCS}/7.6.0/best-practices/555436/hardening"),
        ("Technical Tip: Hardening best practices: secure network and devices",
         f"{COMMUNITY}/technical-tip-hardening-best-practices-secure-network-and-devices-206188"),
    ],
    "psirt": [
        ("FortiGuard PSIRT advisories", PSIRT),
        ("Fortinet PSIRT blogs", "https://www.fortinet.com/blog/psirt-blogs"),
    ],
    "lifecycle": [
        ("Customer Service Tip: Product life cycle information on Fortinet products",
         "https://community.fortinet.com/customer-service-42/"
         "customer-service-tip-product-life-cycle-information-on-fortinet-products-96482"),
        ("FortiOS 7.6 Admin Guide: Required firmware upgrades for appliances that have reached EOES",
         f"{DOCS}/7.6.5/administration-guide/320693/required-firmware-upgrades-for-fortigate-appliances-"
         "with-invalid-support-contracts-or-that-have-reached-eoes"),
    ],
    "upgrade": [
        ("FortiOS Upgrade Path Tool", "https://docs.fortinet.com/upgrade-tool/fortigate"),
        ("FortiOS 7.6 Best Practices: Firmware change management",
         f"{DOCS}/7.6.0/best-practices/338667/firmware-change-management"),
    ],
    "trusthost": [
        ("FortiOS 7.6 Admin Guide: Administrator account options (trusted hosts)",
         f"{DOCS}/7.6.5/administration-guide/14906/administrator-account-options"),
        ("Technical Tip: Limitations of trusted hosts and local-in policies for admin access",
         f"{COMMUNITY}/technical-tip-limitations-of-trusted-hosts-and-local-in-policies-in-fortigate-"
         "management-administrative-access-160810"),
    ],
    "localin": [
        ("FortiOS 7.6 Admin Guide: Local-in policy", f"{DOCS}/7.6.5/administration-guide/363127/local-in-policy"),
        ("Technical Tip: Securing the FortiGate administrative interface against brute-force attacks",
         f"{COMMUNITY}/technical-tip-securing-the-fortigate-administrative-interface-against-brute-force-"
         "attacks-226168"),
    ],
    "admin-mfa": [
        ("FortiOS 7.6 Admin Guide: Administrator account options (multi-factor authentication)",
         f"{DOCS}/7.6.5/administration-guide/14906/administrator-account-options"),
        ("Technical Tip: Add two-factor authentication for FortiGate administrators using FortiToken",
         f"{COMMUNITY}/technical-tip-add-two-factor-authentication-for-fortigate-administrators-using-"
         "fortitoken-94157"),
    ],
    "user-mfa": [
        ("FortiOS 7.6 Admin Guide: Add FortiToken multi-factor authentication",
         f"{DOCS}/7.6.5/administration-guide/332870/add-fortitoken-multi-factor-authentication"),
        ("FortiOS 7.4 Admin Guide: SSL VPN with FortiToken mobile push authentication",
         f"{DOCS}/7.4.8/administration-guide/183204/ssl-vpn-with-fortitoken-mobile-push-authentication"),
    ],
    "password-policy": [
        ("FortiOS 7.6 Admin Guide: Password policy", f"{DOCS}/7.6.5/administration-guide/364729/password-policy"),
    ],
    "lockout": [
        ("FortiOS 7.6 Admin Guide: Setting the administrator password retries and lockout time",
         f"{DOCS}/7.6.5/administration-guide/631730/setting-the-administrator-password-retries-and-lockout-time"),
    ],
    "admin-timeout": [
        ("FortiOS 7.6 Admin Guide: Setting the idle timeout time",
         f"{DOCS}/7.6.5/administration-guide/215451/setting-the-idle-timeout-time"),
        ("FortiOS 7.6 Best Practices: Administrative settings",
         f"{DOCS}/7.6.0/best-practices/103945/administrative-settings"),
    ],
    "maintainer": [
        ("Technical Tip: Effect of disabling the maintainer account",
         f"{COMMUNITY}/technical-tip-effect-of-disabling-the-maintainer-account-98423"),
    ],
    "banner": [
        ("Technical Tip: Enabling and using the admin disclaimer page",
         f"{COMMUNITY}/technical-tip-enabling-and-using-the-admin-disclaimer-page-99996"),
        ("FortiOS 7.6 Admin Guide: Replacement messages",
         f"{DOCS}/7.6.5/administration-guide/131140/replacement-messages"),
    ],
    "private-data-encryption": [
        ("How to enable the private-data-encryption feature on a standalone FortiGate",
         f"{COMMUNITY}/how-to-enable-private-data-encryption-feature-on-a-standalone-fortigate-181068"),
        ("FortiOS 7.6 Best Practices: Hardening (secure password storage)",
         f"{DOCS}/7.6.0/best-practices/555436/hardening"),
    ],
    "strong-crypto": [
        ("Technical Tip: How to enable strong encryption for HTTPS/SSH admin access",
         f"{COMMUNITY}/technical-tip-how-to-enable-strong-encryption-for-https-ssh-admin-access-to-a-"
         "fortigate-94770"),
        ("FortiOS 7.6 Admin Guide: FortiGate encryption algorithm cipher suites",
         f"{DOCS}/7.6.5/administration-guide/484445/fortigate-encryption-algorithm-cipher-suites"),
        ("FortiOS 7.4 CLI Reference: config system global",
         f"{DOCS}/7.4.8/cli-reference/339914554/config-system-global"),
    ],
    "admin-access-interface": [
        ("FortiOS 7.6 Admin Guide: Interface settings (administrative access)",
         f"{DOCS}/7.6.5/administration-guide/574723/interface-settings"),
        ("FortiOS 7.6 Best Practices: User authentication for management network access",
         f"{DOCS}/7.6.0/best-practices/127480/user-authentication-for-management-network-access"),
    ],
    "admin-ports": [
        ("Technical Tip: Change the port for admin access to the firewall",
         f"{COMMUNITY}/technical-tip-change-the-port-for-the-admin-access-to-the-firewall-93795"),
    ],
    "snmp": [
        ("FortiOS 7.6 Admin Guide: SNMP basic configuration",
         f"{DOCS}/7.6.5/administration-guide/325005/basic-configuration"),
        ("FortiOS 7.4 CLI Reference: config system snmp user",
         f"{DOCS}/7.4.8/cli-reference/292257317/config-system-snmp-user"),
        ("FortiOS 7.4 CLI Reference: config system snmp community",
         f"{DOCS}/7.4.8/cli-reference/111967164/config-system-snmp-community"),
    ],
    "ntp": [
        ("FortiOS 7.6 Admin Guide: Setting the system time",
         f"{DOCS}/7.6.5/administration-guide/512210/setting-the-system-time"),
    ],
    "fortiguard-updates": [
        ("FortiOS 7.6 Admin Guide: Scheduled updates", f"{DOCS}/7.6.5/administration-guide/655726/scheduled-updates"),
    ],
    "log-remote": [
        ("FortiOS 7.6 Admin Guide: Logging to FortiAnalyzer",
         f"{DOCS}/7.6.5/administration-guide/235849/logging-to-fortianalyzer"),
        ("FortiOS 7.6 Best Practices: Logging and reporting",
         f"{DOCS}/7.6.0/best-practices/691328/logging-and-reporting"),
    ],
    "syslog-tls": [
        ("Technical Tip: How to send encrypted logs to a syslog server",
         f"{COMMUNITY}/technical-tip-how-to-send-encrypted-logs-to-syslog-server-126495"),
        ("FortiOS 7.4 CLI Reference: config log syslogd setting",
         f"{DOCS}/7.4.8/cli-reference/141516630/config-log-syslogd-setting"),
    ],
    "implicit-deny-log": [
        ("Technical Tip: Implicit deny logs", f"{COMMUNITY}/technical-tip-implicit-deny-logs-96617"),
        ("FortiOS 7.4 CLI Reference: config log setting",
         f"{DOCS}/7.4.8/cli-reference/196223761/config-log-setting"),
    ],
    "sslvpn": [
        ("FortiOS 7.4 Admin Guide: SSL VPN security best practices",
         f"{DOCS}/7.4.8/administration-guide/947829/ssl-vpn-security-best-practices"),
        ("FortiOS 7.6 Best Practices: SSL VPN and Agentless VPN",
         f"{DOCS}/7.6.0/best-practices/566002/ssl-vpn-and-agentless-vpn"),
        ("Technical Tip: Hardening FortiGate SSL VPN",
         f"{COMMUNITY}/technical-tip-hardening-fortigate-ssl-vpn-best-practices-for-enhanced-security-185441"),
    ],
    "sslvpn-cert": [
        ("FortiOS 7.4 Admin Guide: SSL VPN security best practices (non-factory certificate)",
         f"{DOCS}/7.4.8/administration-guide/947829/ssl-vpn-security-best-practices"),
        ("FortiOS 7.6 Best Practices: Certificate usage", f"{DOCS}/7.6.0/best-practices/335477/certificate-usage"),
    ],
    "sslvpn-removal": [
        ("FortiOS 7.6 Admin Guide: SSL VPN tunnel mode to IPsec VPN migration",
         f"{DOCS}/7.6.5/administration-guide/155142/ssl-vpn-tunnel-mode-to-ipsec-vpn-migration"),
        ("Technical Tip: Changes on SSL VPN modes starting from v7.6.3",
         f"{COMMUNITY}/technical-tip-changes-on-ssl-vpn-modes-starting-from-v7-6-3-204117"),
    ],
    "ipsec": [
        ("FortiOS 7.6 Admin Guide: Phase 1 configuration",
         f"{DOCS}/7.6.5/administration-guide/790613/phase-1-configuration"),
        ("FortiOS 7.6 Admin Guide: Phase 2 configuration",
         f"{DOCS}/7.6.5/administration-guide/604285/phase-2-configuration"),
        ("FortiOS 7.6 Best Practices: IPsec VPN", f"{DOCS}/7.6.0/best-practices/368512/ipsec-vpn"),
    ],
    "ikev2": [
        ("FortiOS 7.6 Admin Guide: Choosing IKE version 1 and 2",
         f"{DOCS}/7.6.5/administration-guide/167137/choosing-ike-version-1-and-2"),
    ],
    "aggressive-mode": [
        ("Technical Tip: Differences between aggressive and main mode in IPsec VPN",
         f"{COMMUNITY}/technical-tip-differences-between-aggressive-and-main-mode-in-ipsec-vpn-"
         "configurations-98045"),
        ("FortiOS 7.4 Admin Guide: Pre-shared key vs digital certificates",
         f"{DOCS}/7.4.8/administration-guide/560886/pre-shared-key-vs-digital-certificates"),
    ],
    "policy": [
        ("FortiOS 7.6 Best Practices: Policies", f"{DOCS}/7.6.0/best-practices/862226/policies"),
        ("FortiOS 7.6 Admin Guide: Firewall policy", f"{DOCS}/7.6.5/administration-guide/656084/firewall-policy"),
    ],
    "policy-logging": [
        ("Technical Tip: 'Security Events' vs 'All Sessions' when logging allowed traffic",
         f"{COMMUNITY}/technical-tip-difference-between-security-events-and-all-session-in-log-allowed-"
         "traffic-in-firewall-policy-104974"),
        ("FortiOS 7.4 CLI Reference: config firewall policy",
         f"{DOCS}/7.4.8/cli-reference/333889629/config-firewall-policy"),
    ],
    "security-profiles": [
        ("FortiOS 7.6 Best Practices: Security profiles", f"{DOCS}/7.6.0/best-practices/889496/security-profiles"),
        ("FortiOS 7.6 Admin Guide: Security Profiles",
         f"{DOCS}/7.6.5/administration-guide/680955/security-profiles"),
    ],
    "vip": [
        ("FortiOS 7.6 Admin Guide: Static virtual IPs",
         f"{DOCS}/7.6.5/administration-guide/510402/static-virtual-ips"),
        ("FortiOS 7.6 Admin Guide: Virtual IPs with port forwarding",
         f"{DOCS}/7.6.5/administration-guide/155333/virtual-ips-with-port-forwarding"),
    ],
    # Specific advisories
    "cve-2018-13379": [("FG-IR-18-384 (CVE-2018-13379): SSL VPN file leak / credential disclosure",
                        f"{PSIRT}/FG-IR-18-384")],
    "cve-2022-40684": [("FG-IR-22-377 (CVE-2022-40684): authentication bypass in the admin interface",
                        f"{PSIRT}/FG-IR-22-377")],
    "cve-2022-42475": [("FG-IR-22-398 (CVE-2022-42475): heap-based buffer overflow in sslvpnd",
                        f"{PSIRT}/FG-IR-22-398")],
    "cve-2023-27997": [("FG-IR-23-097 (CVE-2023-27997): heap overflow in SSL-VPN pre-authentication",
                        f"{PSIRT}/FG-IR-23-097")],
    "cve-2024-21762": [("FG-IR-24-015 (CVE-2024-21762): out-of-bounds write in sslvpnd",
                        f"{PSIRT}/FG-IR-24-015")],
    "cve-2024-55591": [("FG-IR-24-535 (CVE-2024-55591): authentication bypass in the Node.js websocket module",
                        f"{PSIRT}/FG-IR-24-535")],
    "symlink-persistence": [
        ("Fortinet PSIRT blog: Analysis of threat actor activity (SSL-VPN symlink persistence, April 2025)",
         "https://www.fortinet.com/blog/psirt-blogs/analysis-of-threat-actor-activity"),
        ("FG-IR-25-934 (CVE-2025-68686): SSL-VPN symlink persistence patch bypass", f"{PSIRT}/FG-IR-25-934"),
    ],
}

# --------------------------------------------------------------------------- knowledge base

KB: dict[str, dict] = {

    # ---------------------------------------------------------------- firmware
    "GEN-001": dict(
        summary="The file has no version header, so the FortiOS version could not be assessed.",
        risk_summary="An outdated, vulnerable firmware version could go unnoticed.",
        fix_summary="Audit a full backup taken from the device, which includes the version header.",
        description=(
            "FortiGate configuration backups start with a '#config-version=' line that records the model, "
            "FortiOS version and build. This file does not have one, usually because it is partial 'show' "
            "output or an edited copy. Without it the tool cannot compare the firmware with supported "
            "branches or published advisories."),
        risk=(
            "Firmware age is one of the strongest predictors of compromise for FortiGate devices: most "
            "mass-exploitation campaigns target vulnerabilities for which patches already exist. If the "
            "version is unknown, this exposure cannot be assessed."),
        remediation=(
            "Take a full configuration backup (System > Configuration > Backup, or the CLI below) and audit "
            "that instead. Alternatively, read the version from 'get system status' and check it against "
            "the FortiGuard PSIRT advisories manually.\n\n"
            "get system status\n"
            "execute backup config tftp fgt-backup.conf <tftp-server-ip>"),
        refs=["psirt"],
    ),
    "GEN-002": dict(
        summary="The FortiOS branch is older than the oldest branch treated as supported.",
        risk_summary="Unsupported firmware no longer receives security fixes and accumulates exploitable flaws.",
        fix_summary="Upgrade to the latest patch of a supported FortiOS branch, following Fortinet's upgrade path.",
        description=(
            "The configuration was saved by a FortiOS release older than the minimum branch configured in "
            "the tool (MIN_SUPPORTED_BRANCH in fortigate_audit.py). Fortinet publishes end-of-engineering-"
            "support and end-of-support dates for every branch; after end of support, no further security "
            "fixes are released for it."),
        risk=(
            "Devices on unsupported branches keep every vulnerability found after support ended. FortiOS has "
            "had several critical, pre-authentication remote code execution flaws (for example "
            "CVE-2022-42475, CVE-2023-27997 and CVE-2024-21762 in SSL-VPN, and the admin authentication "
            "bypasses CVE-2022-40684 and CVE-2024-55591) that were exploited in the wild, often within days "
            "of disclosure. Internet-facing firewalls are scanned for these continuously."),
        remediation=(
            "1. Check the branch's support dates on Fortinet's product life cycle page.\n"
            "2. Use the FortiOS upgrade path tool to plan the route: you often have to step through "
            "intermediate versions.\n"
            "3. Back up the configuration, read the release notes, and upgrade in a maintenance window.\n"
            "4. After upgrading, re-run this audit; newer releases change some defaults.\n\n"
            "execute backup config tftp fgt-backup.conf <tftp-server-ip>\n"
            "get system status"),
        refs=["lifecycle", "upgrade", "psirt"],
    ),
    "GEN-003": dict(
        summary="Reminder to confirm that the firmware build has all current security patches.",
        risk_summary="FortiOS regularly receives critical advisories that attackers exploit quickly.",
        fix_summary="Check the version against FortiGuard PSIRT advisories and apply the latest patch release.",
        description=(
            "This is an informational check that records the model and firmware found in the file. A "
            "configuration file cannot show whether the build is affected by current advisories, so the "
            "version should be checked against the FortiGuard PSIRT list."),
        risk=(
            "Fortinet publishes advisories every month, and several critical FortiOS flaws have been added to "
            "CISA's Known Exploited Vulnerabilities catalogue. SSL-VPN and the administrative interface are "
            "the most frequently targeted components. Patching late is the most common cause of FortiGate "
            "compromise."),
        remediation=(
            "1. Look up the FortiOS version on the FortiGuard PSIRT advisories page (filter by FortiOS).\n"
            "2. If any advisory applies, upgrade to a fixed release and apply any listed workarounds.\n"
            "3. For devices that were exposed while vulnerable, follow the advisory's indicators of "
            "compromise: patching does not remove an attacker who is already in."),
        refs=["psirt", "upgrade"],
    ),

    # ---------------------------------------------------------------- system global
    "GLB-001": dict(
        summary="Administrator sessions stay open for a long time when idle.",
        risk_summary="An unattended, logged-in session can be used by someone else.",
        fix_summary="Set admintimeout to 10 minutes or less.",
        description=(
            "admintimeout sets how many idle minutes pass before an administrator's GUI, SSH or console "
            "session is logged out. The default is 5 minutes; this device uses a longer value."),
        risk=(
            "An open administrative session on an unlocked workstation, jump host or shared console gives "
            "full control of the firewall to whoever finds it. Long-lived sessions also widen the window for "
            "session token theft from a compromised admin workstation."),
        remediation=(
            "Set an idle timeout of 10 minutes or less (5 is the default).\n\n"
            "config system global\n"
            "    set admintimeout 10\n"
            "end"),
        refs=["admin-timeout", "hardening"],
    ),
    "GLB-002": dict(
        summary="strong-crypto is disabled, so weak ciphers are accepted for administration.",
        risk_summary="Admin sessions can be negotiated with weak algorithms that are open to interception.",
        fix_summary="Enable strong-crypto in 'config system global'.",
        description=(
            "With strong-crypto enabled (the default), the FortiGate only uses strong ciphers and hashes for "
            "HTTPS and SSH administration and for some other management connections. This device has it "
            "disabled, usually to support an old client or management system."),
        risk=(
            "Weak ciphers (such as RC4, 3DES, or SHA-1 based suites) make it easier for an attacker in the "
            "network path to decrypt or tamper with administrative sessions, exposing credentials and "
            "configuration. Security scanners and compliance standards (PCI DSS, for example) also flag it."),
        remediation=(
            "Enable strong cryptography. If an old tool stops working, upgrade the tool rather than weakening "
            "the firewall.\n\n"
            "config system global\n"
            "    set strong-crypto enable\n"
            "end"),
        refs=["strong-crypto", "hardening"],
    ),
    "GLB-003": dict(
        summary="The admin web interface accepts TLS 1.0 or 1.1.",
        risk_summary="Deprecated TLS versions have known weaknesses and fail compliance requirements.",
        fix_summary="Allow only TLS 1.2 and 1.3 for admin HTTPS.",
        description=(
            "admin-https-ssl-versions lists the TLS versions the HTTPS administration interface accepts. "
            "This device still allows TLS 1.0 or 1.1, which were formally deprecated in 2021 (RFC 8996)."),
        risk=(
            "TLS 1.0 and 1.1 rely on older constructions with known attacks (BEAST, and SHA-1/MD5 based "
            "handshakes). An attacker in the path can try to force a downgrade. Most compliance frameworks "
            "require TLS 1.2 or later."),
        remediation=(
            "config system global\n"
            "    set admin-https-ssl-versions tlsv1-2 tlsv1-3\n"
            "end"),
        refs=["strong-crypto"],
    ),
    "GLB-004": dict(
        summary="TLS connections made by the FortiGate itself allow TLS 1.0 or 1.1.",
        risk_summary="Connections to FortiGuard, LDAPS, email or other services may use deprecated TLS.",
        fix_summary="Set ssl-min-proto-version to TLSv1-2.",
        description=(
            "ssl-min-proto-version sets the lowest TLS version the FortiGate offers when it connects out as "
            "a client, for example to FortiGuard, LDAP over TLS, SMTP alerts or FortiSandbox. This device "
            "allows TLS 1.0 or 1.1."),
        risk=(
            "If a server or an attacker in the path offers only a legacy protocol, the FortiGate will accept "
            "it. Credentials sent over these connections, such as LDAP bind passwords, could then be exposed."),
        remediation=(
            "config system global\n"
            "    set ssl-min-proto-version TLSv1-2\n"
            "end"),
        refs=["strong-crypto"],
    ),
    "GLB-005": dict(
        summary="HTTP admin connections are not redirected to HTTPS.",
        risk_summary="Administrators may log in over cleartext HTTP.",
        fix_summary="Enable admin-https-redirect, and remove HTTP from interface admin access.",
        description=(
            "With admin-https-redirect enabled (the default), a browser that connects to the admin interface "
            "over HTTP is sent to HTTPS. It is disabled here, so if HTTP admin access is allowed on any "
            "interface, the login page is served without encryption."),
        risk=(
            "Credentials and session cookies sent over HTTP can be read by anyone able to capture traffic on "
            "the path, which leads directly to full device compromise."),
        remediation=(
            "config system global\n"
            "    set admin-https-redirect enable\n"
            "end\n\n"
            "Also remove 'http' from 'allowaccess' on every interface (see IF-001)."),
        refs=["admin-access-interface"],
    ),
    "GLB-006": dict(
        summary="Failed admin logins are not locked out quickly or for long.",
        risk_summary="Attackers can try many passwords against the admin interface.",
        fix_summary="Lock out after 3 failed attempts for at least 300 seconds.",
        description=(
            "admin-lockout-threshold is the number of failed logins allowed before an address is locked out, "
            "and admin-lockout-duration is how long, in seconds, the lockout lasts. The defaults are 3 "
            "attempts and 60 seconds; this device is more permissive."),
        risk=(
            "A high threshold or short lockout makes online password guessing against HTTPS or SSH "
            "administration practical, especially where admin access is reachable from untrusted networks."),
        remediation=(
            "config system global\n"
            "    set admin-lockout-threshold 3\n"
            "    set admin-lockout-duration 300\n"
            "end\n\n"
            "Also restrict where admin logins can come from (trusted hosts and local-in policies)."),
        refs=["lockout", "hardening"],
    ),
    "GLB-007": dict(
        summary="The 'maintainer' password-recovery account is enabled.",
        risk_summary="Anyone with physical console access can reset the admin password.",
        fix_summary="Disable admin-maintainer where physical access is not fully controlled.",
        description=(
            "The maintainer account lets someone at the serial console log in shortly after a power cycle, "
            "using a username of 'maintainer' and a password derived from the device's serial number, and "
            "reset administrator passwords. It is enabled by default."),
        risk=(
            "Anyone with brief physical access (a shared rack, a branch office cupboard, a remote site) can "
            "power-cycle the unit and take full control without knowing any password. The serial number is "
            "printed on the chassis."),
        remediation=(
            "If the device is not in a physically controlled location, disable the account. Make sure you "
            "have another recovery route first (a documented break-glass admin account and configuration "
            "backups), because a forgotten password can then only be recovered by a factory reset.\n\n"
            "config system global\n"
            "    set admin-maintainer disable\n"
            "end"),
        refs=["maintainer"],
    ),
    "GLB-008": dict(
        summary="No warning banner is shown before administrator login.",
        risk_summary="Without a banner, legal action against unauthorised users may be harder.",
        fix_summary="Enable pre-login-banner and set an authorised-use warning.",
        description=(
            "A pre-login banner shows a message (typically 'authorised use only, activity is monitored') "
            "before the admin login prompt. It is disabled by default."),
        risk=(
            "This is a governance control rather than a technical one. In some jurisdictions a clear warning "
            "makes it easier to prosecute misuse and to justify monitoring, and many security standards and "
            "audits expect one."),
        remediation=(
            "config system global\n"
            "    set pre-login-banner enable\n"
            "end\n\n"
            "Then edit the text under System > Replacement Messages > Administration > Pre-login Disclaimer "
            "Message (or 'config system replacemsg admin pre_admin-disclaimer-text')."),
        refs=["banner"],
    ),
    "GLB-009": dict(
        summary="Secrets in the configuration are encrypted with Fortinet's default key.",
        risk_summary="Anyone who obtains a backup can recover VPN keys and passwords more easily.",
        fix_summary="Enable private-data-encryption with your own key and keep the key safe.",
        description=(
            "Pre-shared keys, RADIUS/LDAP secrets and other passwords are stored encrypted in the "
            "configuration. By default the same built-in key is used on every FortiGate. With "
            "private-data-encryption enabled, a key you supply is used instead."),
        risk=(
            "Configuration backups are copied to file shares, ticket systems and email. Secrets encrypted "
            "with a key shared by every device can be decrypted by anyone with a copy of the file. That "
            "exposes VPN pre-shared keys, directory service accounts and other credentials."),
        remediation=(
            "Enable it, and enter a 32-digit hexadecimal key when prompted. Record the key in your secrets "
            "vault: a backup made with this enabled cannot be restored to another unit without the key.\n\n"
            "config system global\n"
            "    set private-data-encryption enable\n"
            "end"),
        refs=["private-data-encryption"],
    ),
    "GLB-010": dict(
        summary="TLS cipher suites without forward secrecy are allowed.",
        risk_summary="Recorded traffic could be decrypted later if the device's private key leaks.",
        fix_summary="Disable ssl-static-key-ciphers.",
        description=(
            "Static-key cipher suites use RSA key exchange. Unlike (EC)DHE suites, they do not provide "
            "forward secrecy. FortiOS allows them unless ssl-static-key-ciphers is disabled."),
        risk=(
            "Without forward secrecy, anyone who records encrypted management traffic and later obtains the "
            "server's private key can decrypt every recorded session, including credentials."),
        remediation=(
            "config system global\n"
            "    set ssl-static-key-ciphers disable\n"
            "end"),
        refs=["strong-crypto"],
    ),
    "GLB-011": dict(
        summary="HTTPS or SSH administration uses the default port.",
        risk_summary="Default ports are the first ones automated scanners probe.",
        fix_summary="Optionally move admin services to non-default ports; restrict access first.",
        description=(
            "Administrative HTTPS listens on 443 and SSH on 22 by default. Changing the ports is optional "
            "and does not make the interface secure by itself."),
        risk=(
            "This is a low-value hardening step. It reduces noise from opportunistic scanning, and can free "
            "port 443 for SSL-VPN, but it is not a substitute for restricting where admin access is allowed "
            "from."),
        remediation=(
            "First restrict admin access (trusted hosts, local-in policies, no admin on WAN). Then, if "
            "wanted:\n\n"
            "config system global\n"
            "    set admin-sport 8443\n"
            "    set admin-ssh-port 2222\n"
            "end"),
        refs=["admin-ports", "localin"],
    ),

    # ---------------------------------------------------------------- password policy
    "PWD-001": dict(
        summary="No password policy is enforced for administrator accounts.",
        risk_summary="Admins can set short or simple passwords that are easy to guess.",
        fix_summary="Enable the password policy with a minimum length of 12 or more.",
        description=(
            "'config system password-policy' sets the length and complexity rules for local administrator "
            "passwords (and optionally IPsec pre-shared keys). It is disabled by default, so any password is "
            "accepted."),
        risk=(
            "Weak administrator passwords are a leading cause of firewall compromise, especially where admin "
            "access is reachable from wide networks. Without a policy, nothing stops a password such as "
            "'Fortinet1'."),
        remediation=(
            "config system password-policy\n"
            "    set status enable\n"
            "    set apply-to admin-password\n"
            "    set minimum-length 14\n"
            "    set min-lower-case-letter 1\n"
            "    set min-upper-case-letter 1\n"
            "    set min-number 1\n"
            "    set min-non-alphanumeric 1\n"
            "    set reuse-password disable\n"
            "end\n\n"
            "Existing passwords are only checked when they are next changed."),
        refs=["password-policy"],
    ),
    "PWD-002": dict(
        summary="The administrator password policy allows short passwords.",
        risk_summary="Short passwords are much easier to guess or crack.",
        fix_summary="Raise minimum-length to at least 12 (14 or more preferred).",
        description=(
            "A password policy is enabled, but its minimum length is below 12 characters. Length matters "
            "more than complexity for resistance to guessing."),
        risk=(
            "Eight-character passwords can be brute-forced quickly if a hash is ever exposed, and are more "
            "likely to be guessed online."),
        remediation=(
            "config system password-policy\n"
            "    set minimum-length 14\n"
            "end"),
        refs=["password-policy"],
    ),

    # ---------------------------------------------------------------- administrators
    "ADM-001": dict(
        summary="An administrator account can log in from any IP address.",
        risk_summary="Stolen or guessed credentials work from anywhere that can reach the admin interface.",
        fix_summary="Set trusted hosts for every admin, limited to your management networks.",
        description=(
            "Trusted hosts (trusthost1 to trusthost10, and ip6-trusthost) limit which source addresses an "
            "administrator may log in from. This account has none set, or only 0.0.0.0/0, so logins are "
            "accepted from any address that can reach an admin interface."),
        risk=(
            "If the account's password is phished, guessed or reused, an attacker can use it from anywhere. "
            "Trusted hosts also reduce exposure to some authentication bypass vulnerabilities. For "
            "super_admin accounts this means full control of the device."),
        remediation=(
            "Limit every administrator to the management subnets or jump hosts they actually use:\n\n"
            "config system admin\n"
            "    edit \"<admin-name>\"\n"
            "        set trusthost1 10.10.0.0 255.255.255.0\n"
            "        set trusthost2 10.20.5.10 255.255.255.255\n"
            "    next\n"
            "end\n\n"
            "Trusted hosts are checked at login. To also keep the admin service itself unreachable from "
            "other networks, add a local-in policy."),
        refs=["trusthost", "localin"],
    ),
    "ADM-002": dict(
        summary="A local administrator account has no multi-factor authentication.",
        risk_summary="A single stolen or guessed password gives full administrative access.",
        fix_summary="Enable two-factor authentication (FortiToken, email or FortiToken Cloud) for the account.",
        description=(
            "FortiOS supports two-factor authentication for administrators, using FortiToken (hardware or "
            "mobile), FortiToken Cloud, email or SMS codes. This local account logs in with a password only."),
        risk=(
            "Passwords are phished, reused across systems and found in breach dumps. Without a second factor, "
            "one leaked password is enough to reconfigure the firewall, create VPN accounts or open the "
            "network. MFA for privileged access is required by most security frameworks."),
        remediation=(
            "Assign a FortiToken (or use email codes) to each administrator:\n\n"
            "config system admin\n"
            "    edit \"<admin-name>\"\n"
            "        set two-factor fortitoken\n"
            "        set fortitoken \"<token-serial>\"\n"
            "        set email-to \"<admin-email>\"\n"
            "    next\n"
            "end\n\n"
            "Alternatively, authenticate administrators through RADIUS/SAML with MFA enforced there."),
        refs=["admin-mfa"],
    ),
    "ADM-003": dict(
        summary="An administrator account appears to have no password.",
        risk_summary="Anyone able to reach the admin interface may log in without a password.",
        fix_summary="Set a strong password on the account, or delete it.",
        description=(
            "Backups normally contain each administrator's password as an encrypted hash ('set password "
            "ENC ...'). This account has no password line and does not use remote authentication. On older "
            "FortiOS releases, the factory 'admin' account has an empty password until one is set."),
        risk=(
            "An account without a password can be used by anyone who can reach an admin interface, which "
            "means complete compromise of the device. If the file was edited to remove secrets, this may be "
            "a false positive, so confirm on the device."),
        remediation=(
            "Confirm on the device, then set a strong password or delete the account:\n\n"
            "config system admin\n"
            "    edit \"<admin-name>\"\n"
            "        set password <new-strong-password>\n"
            "    next\n"
            "end"),
        refs=["hardening"],
    ),
    "ADM-004": dict(
        summary="The default 'admin' account name is in use.",
        risk_summary="Attackers only need to guess the password for a well-known username.",
        fix_summary="Create a named account per administrator and delete 'admin'.",
        description=(
            "Every FortiGate ships with an account called 'admin'. FortiOS cannot rename accounts, so the "
            "usual practice is to create individual named administrator accounts and delete 'admin'."),
        risk=(
            "Password-guessing tools always try 'admin' first, so the attacker only has to find the password. "
            "A shared account also prevents accountability: logs cannot show which person made a change."),
        remediation=(
            "1. Create a named account for each administrator, with trusted hosts and MFA.\n"
            "2. Log in with one of the new accounts and confirm it works.\n"
            "3. Delete the default account:\n\n"
            "config system admin\n"
            "    delete \"admin\"\n"
            "end"),
        refs=["hardening"],
    ),
    "ADM-005": dict(
        summary="A remotely authenticated administrator relies on the external server for MFA.",
        risk_summary="If RADIUS/LDAP/SAML does not enforce MFA, admin access is password-only.",
        fix_summary="Confirm the identity provider enforces MFA for firewall administrators.",
        description=(
            "This administrator authenticates against an external server (RADIUS, LDAP, TACACS+ or SAML), "
            "and FortiGate's own two-factor setting is not used. That is normal when the identity provider "
            "handles MFA, but the configuration file cannot show whether it does."),
        risk=(
            "Plain LDAP authentication is password-only. If the account or group used here is not covered "
            "by an MFA policy on the identity provider, a stolen directory password is enough to administer "
            "the firewall."),
        remediation=(
            "Check that the RADIUS/SAML policy for this account or group requires MFA. If the server is plain "
            "LDAP, enable FortiGate two-factor on the admin account instead:\n\n"
            "config system admin\n"
            "    edit \"<admin-name>\"\n"
            "        set two-factor fortitoken\n"
            "        set fortitoken \"<token-serial>\"\n"
            "    next\n"
            "end"),
        refs=["admin-mfa"],
    ),

    # ---------------------------------------------------------------- interfaces
    "IF-001": dict(
        summary="Administration over cleartext HTTP or Telnet is enabled on an interface.",
        risk_summary="Admin passwords and session data can be captured on the network.",
        fix_summary="Remove http and telnet from allowaccess; use HTTPS and SSH only.",
        description=(
            "The 'allowaccess' list on an interface controls which management protocols the FortiGate "
            "answers on that interface. HTTP and Telnet send everything, including passwords, unencrypted."),
        risk=(
            "Anyone able to capture traffic between the administrator and the firewall (a compromised host, "
            "a spanned switch port, an attacker on Wi-Fi) can read the credentials and take control. On an "
            "internet-facing interface this is critical."),
        remediation=(
            "Remove the cleartext protocols ('unselect' leaves the rest of the list unchanged):\n\n"
            "config system interface\n"
            "    edit \"<interface>\"\n"
            "        unselect allowaccess http telnet\n"
            "    next\n"
            "end"),
        refs=["admin-access-interface"],
    ),
    "IF-002": dict(
        summary="HTTPS, SSH or SNMP management is reachable on an internet-facing interface.",
        risk_summary="The admin interface is exposed to internet-wide scanning and exploitation.",
        fix_summary="Remove admin access from WAN interfaces; manage via a dedicated network or VPN.",
        description=(
            "The interface is treated as internet-facing (role 'wan', a name starting with 'wan', or an "
            "SD-WAN member), and it allows management protocols. The management interface is then reachable "
            "by anyone on the internet unless something else blocks it."),
        risk=(
            "Internet-exposed FortiGate management interfaces are actively hunted. Authentication bypass "
            "flaws such as CVE-2022-40684 and CVE-2024-55591 gave attackers super-admin access on exposed "
            "admin interfaces without credentials and were widely exploited. Exposure also invites password "
            "spraying."),
        remediation=(
            "1. Remove management protocols from WAN interfaces:\n\n"
            "config system interface\n"
            "    edit \"<wan-interface>\"\n"
            "        unselect allowaccess https ssh snmp http telnet\n"
            "    next\n"
            "end\n\n"
            "2. Manage the device from an internal management network or over VPN.\n"
            "3. If remote admin over the internet is unavoidable, restrict it to known source addresses with "
            "a local-in policy as well as trusted hosts."),
        refs=["admin-access-interface", "localin", "cve-2022-40684", "cve-2024-55591"],
    ),
    "IF-003": dict(
        summary="An internet-facing interface responds to ping.",
        risk_summary="The device is easy to discover and fingerprint from the internet.",
        fix_summary="Remove ping from allowaccess on WAN interfaces unless needed for monitoring.",
        description=(
            "'ping' in allowaccess makes the interface answer ICMP echo requests. On an internet-facing "
            "interface, anyone can confirm the firewall is there."),
        risk=(
            "Low risk on its own, but it helps attackers map targets and confirm the device is live before "
            "probing other services. Some ISPs or monitoring services do need it, so keep it only when "
            "required."),
        remediation=(
            "config system interface\n"
            "    edit \"<wan-interface>\"\n"
            "        unselect allowaccess ping\n"
            "    next\n"
            "end"),
        refs=["admin-access-interface"],
    ),

    # ---------------------------------------------------------------- SNMP
    "SNMP-001": dict(
        summary="An SNMP community uses a default or easily guessed name.",
        risk_summary="Anyone who can reach SNMP can read device information.",
        fix_summary="Use SNMPv3, or at least a long random community restricted to known hosts.",
        description=(
            "SNMPv1/v2c communities act as passwords. Names like 'public' and 'private' are the first values "
            "every scanner tries."),
        risk=(
            "SNMP exposes interface lists, routing tables, ARP tables, CPU and session data, and system "
            "details useful for planning an attack. A guessable community makes this available to anyone "
            "who can reach the interface."),
        remediation=(
            "Prefer SNMPv3 (see SNMP-003). If v2c must stay, use a long random community and restrict hosts:\n\n"
            "config system snmp community\n"
            "    edit <id>\n"
            "        set name \"<long-random-string>\"\n"
            "    next\n"
            "end"),
        refs=["snmp"],
    ),
    "SNMP-002": dict(
        summary="An SNMP community accepts queries from any address.",
        risk_summary="Any host that can reach the interface can query the device.",
        fix_summary="List only the monitoring servers under the community's 'config hosts'.",
        description=(
            "Each SNMP community can restrict which hosts may query it. This one has no host entries, or "
            "one of 0.0.0.0/0, so any source is accepted."),
        risk=(
            "Combined with a guessable or leaked community, this lets any host on reachable networks read "
            "device data. SNMP is also abused for reflection attacks."),
        remediation=(
            "config system snmp community\n"
            "    edit <id>\n"
            "        config hosts\n"
            "            edit 1\n"
            "                set ip 10.10.0.50 255.255.255.255\n"
            "            next\n"
            "        end\n"
            "    next\n"
            "end\n\n"
            "Also make sure 'snmp' is only in allowaccess on the interfaces the monitoring server uses."),
        refs=["snmp"],
    ),
    "SNMP-003": dict(
        summary="SNMPv1 or v2c is in use.",
        risk_summary="The community string and all SNMP data travel unencrypted.",
        fix_summary="Migrate monitoring to SNMPv3 with authentication and encryption.",
        description=(
            "SNMPv1 and v2c authenticate with a community string sent in cleartext and have no encryption. "
            "SNMPv3 adds user-based authentication and privacy (encryption)."),
        risk=(
            "Anyone capturing traffic between the FortiGate and the monitoring server learns the community "
            "and can then query the device themselves."),
        remediation=(
            "Create an SNMPv3 user, move the monitoring system to it, then delete the community:\n\n"
            "config system snmp user\n"
            "    edit \"monitoring\"\n"
            "        set notify-hosts 10.10.0.50\n"
            "        set security-level auth-priv\n"
            "        set auth-proto sha256\n"
            "        set auth-pwd <auth-password>\n"
            "        set priv-proto aes256\n"
            "        set priv-pwd <privacy-password>\n"
            "    next\n"
            "end"),
        refs=["snmp"],
    ),
    "SNMP-004": dict(
        summary="An SNMPv3 user has neither authentication nor encryption.",
        risk_summary="SNMPv3 is configured but offers no more protection than v1.",
        fix_summary="Set security-level auth-priv with strong algorithms.",
        description="The SNMPv3 user's security level is no-auth-no-priv: no password and no encryption.",
        risk="Anyone who knows or guesses the user name can query the device, and all traffic is readable.",
        remediation=(
            "config system snmp user\n"
            "    edit \"<user>\"\n"
            "        set security-level auth-priv\n"
            "        set auth-proto sha256\n"
            "        set auth-pwd <auth-password>\n"
            "        set priv-proto aes256\n"
            "        set priv-pwd <privacy-password>\n"
            "    next\n"
            "end"),
        refs=["snmp"],
    ),
    "SNMP-005": dict(
        summary="An SNMPv3 user uses weak algorithms (MD5 or DES).",
        risk_summary="Weak algorithms reduce the protection SNMPv3 is meant to give.",
        fix_summary="Use SHA-256 or stronger for authentication and AES-256 for privacy.",
        description="The SNMPv3 user authenticates with MD5 or encrypts with DES, both obsolete.",
        risk=(
            "DES can be broken with modest resources, and MD5 is no longer considered adequate. Captured "
            "SNMP traffic could be decrypted or its credentials attacked offline."),
        remediation=(
            "config system snmp user\n"
            "    edit \"<user>\"\n"
            "        set auth-proto sha256\n"
            "        set priv-proto aes256\n"
            "    next\n"
            "end\n\n"
            "Update the monitoring system to match."),
        refs=["snmp"],
    ),
    "SNMP-006": dict(
        summary="An SNMPv3 user authenticates but does not encrypt.",
        risk_summary="SNMP data, including device details, travels in cleartext.",
        fix_summary="Set security-level auth-priv.",
        description="The SNMPv3 user's security level is auth-no-priv: requests are authenticated but not encrypted.",
        risk=(
            "Configuration and status data returned over SNMP can be read by anyone capturing the traffic. "
            "This is lower risk than no authentication, but still unnecessary exposure."),
        remediation=(
            "config system snmp user\n"
            "    edit \"<user>\"\n"
            "        set security-level auth-priv\n"
            "        set priv-proto aes256\n"
            "        set priv-pwd <privacy-password>\n"
            "    next\n"
            "end"),
        refs=["snmp"],
    ),

    # ---------------------------------------------------------------- time and updates
    "NTP-001": dict(
        summary="NTP time synchronisation is disabled.",
        risk_summary="Wrong time breaks log correlation, certificate checks and MFA codes.",
        fix_summary="Enable ntpsync with FortiGuard or internal NTP servers.",
        description="ntpsync is disabled, so the system clock is not synchronised with a time source.",
        risk=(
            "Clock drift makes logs hard to correlate during an incident, can break certificate validation "
            "and time-based one-time passwords (FortiToken), and weakens evidence quality."),
        remediation=(
            "config system ntp\n"
            "    set ntpsync enable\n"
            "    set type fortiguard\n"
            "end\n\n"
            "To use internal servers, set type custom and add them under 'config ntpserver'."),
        refs=["ntp"],
    ),
    "UPD-001": dict(
        summary="Scheduled FortiGuard updates are disabled.",
        risk_summary="Antivirus, IPS and other signatures go out of date.",
        fix_summary="Enable the autoupdate schedule.",
        description=(
            "The FortiGuard update schedule is disabled, so antivirus, IPS, application control and other "
            "databases are only updated manually."),
        risk=(
            "Security profiles are only as good as their signatures. Out-of-date IPS signatures miss newly "
            "exploited vulnerabilities, which is often when protection matters most."),
        remediation=(
            "config system autoupdate schedule\n"
            "    set status enable\n"
            "    set frequency automatic\n"
            "end\n\n"
            "On older releases without 'automatic', use 'set frequency every' with a short interval. Check "
            "that the device's FortiGuard licences are valid (System > FortiGuard)."),
        refs=["fortiguard-updates"],
    ),

    # ---------------------------------------------------------------- logging
    "LOG-001": dict(
        summary="Logs are not sent to any remote log server.",
        risk_summary="Logs can be lost, and an attacker on the device can erase their tracks.",
        fix_summary="Send logs to FortiAnalyzer, a SIEM or syslog server.",
        description=(
            "No FortiAnalyzer, FortiAnalyzer Cloud, FortiGuard cloud logging or syslog destination is "
            "enabled. Logs are only stored locally on disk or in memory, with limited capacity."),
        risk=(
            "Local logs roll over quickly, are lost when hardware fails, and can be deleted by an attacker "
            "who gains admin access. Without central logs, incidents are detected late and investigations "
            "lack evidence. Most compliance frameworks require off-device log retention."),
        remediation=(
            "Configure at least one remote destination, for example FortiAnalyzer:\n\n"
            "config log fortianalyzer setting\n"
            "    set status enable\n"
            "    set server \"<faz-ip>\"\n"
            "    set upload-option realtime\n"
            "end\n\n"
            "or syslog (see LOG-002 for TLS):\n\n"
            "config log syslogd setting\n"
            "    set status enable\n"
            "    set server \"<syslog-ip>\"\n"
            "end"),
        refs=["log-remote"],
    ),
    "LOG-002": dict(
        summary="Logs are sent to syslog without encryption.",
        risk_summary="Log contents can be read or altered in transit.",
        fix_summary="Use reliable (TCP) syslog with TLS encryption.",
        description=(
            "Syslog is enabled with the default UDP transport and no encryption. Logs travel in cleartext "
            "and UDP gives no delivery guarantee."),
        risk=(
            "Logs reveal internal addresses, user names, and VPN and policy activity. In transit they can be "
            "captured, spoofed or silently dropped, weakening detection and evidence."),
        remediation=(
            "config log syslogd setting\n"
            "    set mode reliable\n"
            "    set port 6514\n"
            "    set enc-algorithm high\n"
            "end\n\n"
            "The syslog server must accept TLS on that port. Install its CA if it uses a private one."),
        refs=["syslog-tls"],
    ),
    "LOG-003": dict(
        summary="Traffic blocked by the implicit deny rule is not logged.",
        risk_summary="Scanning and blocked attack attempts leave no record.",
        fix_summary="Enable fwpolicy-implicit-log (watch log volume).",
        description=(
            "Traffic that matches no policy is dropped by the implicit deny rule. By default this is not "
            "logged."),
        risk=(
            "Blocked connections are often the first sign of reconnaissance, malware beaconing or "
            "misconfiguration. Without these logs they cannot be investigated. Weigh this against log "
            "volume on internet-facing interfaces."),
        remediation=(
            "config log setting\n"
            "    set fwpolicy-implicit-log enable\n"
            "end\n\n"
            "Alternatively, add an explicit deny policy at the bottom with logging, for specific interfaces."),
        refs=["implicit-deny-log"],
    ),

    # ---------------------------------------------------------------- SSL-VPN
    "SSLVPN-001": dict(
        summary="SSL-VPN is enabled on the device.",
        risk_summary="SSL-VPN is the most frequently exploited FortiGate component.",
        fix_summary="Keep it patched with MFA for all users, or move to IPsec VPN / ZTNA.",
        description=(
            "The SSL-VPN portal is listening on the interface and port shown. SSL-VPN is internet-facing by "
            "design, and its web portal and tunnel endpoints run complex pre-authentication code."),
        risk=(
            "FortiOS SSL-VPN has had a series of critical, pre-authentication vulnerabilities exploited at "
            "scale, including CVE-2018-13379 (credential disclosure), CVE-2022-42475 and CVE-2023-27997 (heap "
            "overflows) and CVE-2024-21762 (out-of-bounds write). In April 2025 Fortinet reported that "
            "attackers had left a symbolic-link backdoor on previously compromised SSL-VPN devices, giving "
            "read access that survived patching, and a bypass of that fix followed (CVE-2025-68686). From "
            "FortiOS 7.6.3, Fortinet replaced SSL-VPN tunnel mode with IPsec VPN, and tunnel-mode settings "
            "are not carried over on upgrade."),
        remediation=(
            "1. Keep FortiOS on the latest patch and follow PSIRT advisories closely.\n"
            "2. Require MFA for every VPN user (see USR-001).\n"
            "3. Restrict source addresses or countries where you can, and use a trusted certificate.\n"
            "4. Plan migration to IPsec VPN (IKEv2) with FortiClient, or to ZTNA. Do this before upgrading "
            "to FortiOS 7.6.3 or later, where tunnel mode is no longer available.\n"
            "5. If it is not needed, disable it:\n\n"
            "config vpn ssl settings\n"
            "    unset source-interface\n"
            "end\n"
            "(Releases that have an SSL-VPN 'status' setting can use 'set status disable' instead.)"),
        refs=["sslvpn", "sslvpn-removal", "cve-2018-13379", "cve-2022-42475", "cve-2023-27997",
              "cve-2024-21762", "symlink-persistence"],
    ),
    "SSLVPN-002": dict(
        summary="SSL-VPN accepts TLS 1.0 or 1.1.",
        risk_summary="VPN sessions can be negotiated with deprecated protocols.",
        fix_summary="Set ssl-min-proto-ver to tls1-2.",
        description="The SSL-VPN minimum TLS version is below 1.2 (the default is TLS 1.2).",
        risk=(
            "Legacy TLS weakens the confidentiality of remote-access sessions and allows downgrade attempts. "
            "It is also a common audit finding."),
        remediation=(
            "config vpn ssl settings\n"
            "    set ssl-min-proto-ver tls1-2\n"
            "end"),
        refs=["sslvpn"],
    ),
    "SSLVPN-003": dict(
        summary="SSL-VPN uses the built-in factory (self-signed) certificate.",
        risk_summary="Users cannot verify the server and learn to click through certificate warnings.",
        fix_summary="Install a certificate from a trusted CA and assign it to SSL-VPN.",
        description=(
            "SSL-VPN is presenting 'Fortinet_Factory' or another self-signed certificate. Clients cannot "
            "validate it, so they show warnings or must be configured to ignore errors."),
        risk=(
            "When users are used to accepting certificate warnings, a man-in-the-middle or a look-alike "
            "phishing portal can capture their VPN credentials without raising suspicion."),
        remediation=(
            "Import a certificate for the VPN hostname from a public or enterprise CA (System > "
            "Certificates), then assign it:\n\n"
            "config vpn ssl settings\n"
            "    set servercert \"<your-certificate>\"\n"
            "end\n\n"
            "Make sure FortiClient is set to block invalid certificates."),
        refs=["sslvpn-cert"],
    ),
    "SSLVPN-004": dict(
        summary="SSL-VPN is set to allow low-strength ciphers.",
        risk_summary="Weak ciphers make VPN traffic easier to decrypt.",
        fix_summary="Set the SSL-VPN algorithm to high.",
        description="The SSL-VPN 'algorithm' setting is 'low', which allows weak cipher suites.",
        risk="Remote-access traffic may be protected only by weak encryption that can be attacked.",
        remediation=(
            "config vpn ssl settings\n"
            "    set algorithm high\n"
            "end"),
        refs=["sslvpn"],
    ),
    "SSLVPN-005": dict(
        summary="SSL-VPN sessions stay connected for a long time when idle, or never time out.",
        risk_summary="An unattended or hijacked session stays usable for longer.",
        fix_summary="Set idle-timeout to 900 seconds or less.",
        description="The SSL-VPN idle timeout is disabled (0) or longer than an hour.",
        risk=(
            "Idle VPN sessions on lost, shared or compromised devices keep a path into the network open. "
            "Shorter timeouts limit how long a stolen session cookie remains useful."),
        remediation=(
            "config vpn ssl settings\n"
            "    set idle-timeout 900\n"
            "end"),
        refs=["sslvpn"],
    ),

    # ---------------------------------------------------------------- IPsec
    "IPSEC-001": dict(
        summary="IKE phase 1 allows weak encryption or hashing (DES, 3DES, MD5 or SHA-1).",
        risk_summary="The tunnel's key exchange could be weakened or attacked.",
        fix_summary="Use AES-GCM or AES with SHA-256 or stronger.",
        description=(
            "Phase 1 proposals set the algorithms used to protect the IKE negotiation. This tunnel offers at "
            "least one weak proposal; the weakest option both peers support may be chosen."),
        risk=(
            "DES and 3DES are broken or obsolete, MD5 is broken, and SHA-1 is deprecated. Weak phase 1 "
            "settings can expose the keys that protect the tunnel, and fail most compliance baselines."),
        remediation=(
            "Agree new settings with the remote peer, then:\n\n"
            "config vpn ipsec phase1-interface\n"
            "    edit \"<tunnel>\"\n"
            "        set proposal aes256gcm-prfsha384 aes256-sha256\n"
            "        set dhgrp 21 20 19\n"
            "    next\n"
            "end"),
        refs=["ipsec"],
    ),
    "IPSEC-002": dict(
        summary="IKE phase 1 allows weak Diffie-Hellman groups (1, 2 or 5).",
        risk_summary="Weak DH groups can let a well-resourced attacker recover session keys.",
        fix_summary="Use DH group 14 or higher (19, 20 or 21 preferred).",
        description=(
            "The Diffie-Hellman group sets the strength of the key exchange. Groups 1 (768-bit), 2 (1024-bit) "
            "and 5 (1536-bit) are considered too weak."),
        risk=(
            "Precomputation attacks against 1024-bit groups (such as Logjam research) are within reach of "
            "well-funded attackers, putting recorded VPN traffic at risk of later decryption."),
        remediation=(
            "config vpn ipsec phase1-interface\n"
            "    edit \"<tunnel>\"\n"
            "        set dhgrp 21 20 19\n"
            "    next\n"
            "end\n\n"
            "Change the remote peer at the same time."),
        refs=["ipsec"],
    ),
    "IPSEC-003": dict(
        summary="The tunnel uses IKEv1 aggressive mode with a pre-shared key.",
        risk_summary="An attacker can capture a hash of the PSK and crack it offline.",
        fix_summary="Use IKEv2 (or main mode) and certificates or a long random PSK.",
        description=(
            "In IKEv1 aggressive mode, the responder sends a hash based on the pre-shared key before the "
            "initiator is authenticated. Freely available tools can request and capture it."),
        risk=(
            "With the hash, an attacker can brute-force the PSK offline at high speed, with no lockout. A "
            "cracked PSK may let them impersonate a peer, and for dial-up tunnels it may be one step from "
            "network access."),
        remediation=(
            "Move to IKEv2, coordinating with the peer:\n\n"
            "config vpn ipsec phase1-interface\n"
            "    edit \"<tunnel>\"\n"
            "        set ike-version 2\n"
            "        set psksecret <long-random-key>\n"
            "    next\n"
            "end\n\n"
            "If IKEv1 must remain, use 'set mode main', and prefer certificate authentication or a "
            "PSK of 30+ random characters."),
        refs=["ikev2", "aggressive-mode", "ipsec"],
    ),
    "IPSEC-004": dict(
        summary="The tunnel uses IKEv1.",
        risk_summary="IKEv1 is older and more complex, with weaker options than IKEv2.",
        fix_summary="Use IKEv2 where the remote peer supports it.",
        description=(
            "IKEv1 is the FortiOS default for many tunnel types, but IKEv2 is simpler, more robust and "
            "better supported for modern algorithms and features."),
        risk=(
            "IKEv1 is not insecure by itself in main mode with strong algorithms, but it carries legacy "
            "options (such as aggressive mode) and is being phased out by vendors and standards."),
        remediation=(
            "config vpn ipsec phase1-interface\n"
            "    edit \"<tunnel>\"\n"
            "        set ike-version 2\n"
            "    next\n"
            "end\n\n"
            "Coordinate the change with the remote peer: both ends must match."),
        refs=["ikev2", "ipsec"],
    ),
    "IPSEC-005": dict(
        summary="IPsec phase 2 allows weak encryption or hashing.",
        risk_summary="The data carried inside the tunnel may be weakly protected.",
        fix_summary="Use AES-GCM or AES with SHA-256 or stronger.",
        description=(
            "Phase 2 proposals protect the actual traffic in the tunnel. This selector offers DES, 3DES, "
            "NULL encryption, MD5 or SHA-1."),
        risk=(
            "Weak phase 2 algorithms reduce the confidentiality and integrity of everything sent through the "
            "tunnel. NULL encryption sends traffic in cleartext."),
        remediation=(
            "config vpn ipsec phase2-interface\n"
            "    edit \"<selector>\"\n"
            "        set proposal aes256gcm aes256-sha256\n"
            "    next\n"
            "end"),
        refs=["ipsec"],
    ),
    "IPSEC-006": dict(
        summary="Perfect forward secrecy (PFS) is disabled for an IPsec phase 2.",
        risk_summary="One compromised key can expose more of the tunnel's traffic.",
        fix_summary="Enable PFS with a strong DH group.",
        description=(
            "With PFS, each phase 2 rekey performs a fresh Diffie-Hellman exchange, so session keys are "
            "independent. PFS is enabled by default and has been turned off here."),
        risk=(
            "Without PFS, phase 2 keys are derived from phase 1 key material. If that is compromised, more "
            "of the recorded traffic can be decrypted."),
        remediation=(
            "config vpn ipsec phase2-interface\n"
            "    edit \"<selector>\"\n"
            "        set pfs enable\n"
            "        set dhgrp 21 20 19\n"
            "    next\n"
            "end"),
        refs=["ipsec"],
    ),
    "IPSEC-007": dict(
        summary="IPsec phase 2 PFS uses weak Diffie-Hellman groups.",
        risk_summary="Forward secrecy is only as strong as the DH group behind it.",
        fix_summary="Use DH group 14 or higher.",
        description="PFS is enabled but the phase 2 DH groups include group 1, 2 or 5.",
        risk="Weak groups undermine the protection that PFS is meant to provide (see IPSEC-002).",
        remediation=(
            "config vpn ipsec phase2-interface\n"
            "    edit \"<selector>\"\n"
            "        set dhgrp 21 20 19\n"
            "    next\n"
            "end"),
        refs=["ipsec"],
    ),

    # ---------------------------------------------------------------- users
    "USR-001": dict(
        summary="Local user accounts have no multi-factor authentication.",
        risk_summary="If they are VPN users, a stolen password gives network access.",
        fix_summary="Enable two-factor authentication for every user who can connect remotely.",
        description=(
            "These local users authenticate with a password only. If they are members of SSL-VPN or IPsec "
            "dial-up groups, they can open a remote-access tunnel with that password alone."),
        risk=(
            "VPN credentials are a top target for phishing, password spraying and infostealer malware, and "
            "breach reports repeatedly name VPNs without MFA as the initial access point for ransomware."),
        remediation=(
            "Assign a FortiToken (or email code) to each remote user:\n\n"
            "config user local\n"
            "    edit \"<user>\"\n"
            "        set two-factor fortitoken\n"
            "        set fortitoken \"<token-serial>\"\n"
            "        set email-to \"<user-email>\"\n"
            "    next\n"
            "end\n\n"
            "Better still, authenticate VPN users through SAML or RADIUS with your identity provider's MFA, "
            "and remove local accounts."),
        refs=["user-mfa"],
    ),

    # ---------------------------------------------------------------- policies
    "POL-001": dict(
        summary="A firewall policy allows any source to any destination on any service.",
        risk_summary="The firewall provides no filtering for this traffic path.",
        fix_summary="Replace it with policies that allow only the required sources, destinations and services.",
        description=(
            "This policy accepts traffic with source 'all', destination 'all' and service 'ALL'. Every "
            "connection between the listed interfaces is allowed. When the source interface is "
            "internet-facing or 'any', the internal network is open to the internet."),
        risk=(
            "Any-to-any rules defeat network segmentation. Malware can move laterally and data can leave "
            "freely, and an inbound any-any rule exposes every internal service to the internet. They also "
            "make the rule base impossible to review and fail every compliance standard."),
        remediation=(
            "1. Enable logging on the policy temporarily to learn what traffic actually uses it.\n"
            "2. Create specific policies for the required flows (named address objects and services).\n"
            "3. Disable, then delete, the broad policy.\n\n"
            "config firewall policy\n"
            "    edit <id>\n"
            "        set srcaddr \"<specific-source>\"\n"
            "        set dstaddr \"<specific-destination>\"\n"
            "        set service \"HTTPS\" \"DNS\"\n"
            "    next\n"
            "end"),
        refs=["policy", "policy-logging"],
    ),
    "POL-002": dict(
        summary="All services are allowed from any internet source to the listed destinations.",
        risk_summary="Every port on the destination is exposed to the internet.",
        fix_summary="Limit the policy to the published service(s) and, where possible, known sources.",
        description=(
            "The policy accepts traffic from internet-facing interfaces, from any source address, on every "
            "service, to the destinations shown (often a VIP)."),
        risk=(
            "Every listening service on the destination becomes reachable from the internet, including "
            "management, database and file-sharing ports the publisher did not intend to expose."),
        remediation=(
            "config firewall policy\n"
            "    edit <id>\n"
            "        set service \"HTTPS\"\n"
            "        set srcaddr \"<partner-or-geo-address>\"   # if access can be limited\n"
            "        set ips-sensor \"default\"\n"
            "    next\n"
            "end"),
        refs=["policy", "vip"],
    ),
    "POL-003": dict(
        summary="A policy allows ALL services.",
        risk_summary="More ports and protocols are open than the business needs.",
        fix_summary="List only the services that are required.",
        description="The policy's service is 'ALL', so every protocol and port is permitted for the matched addresses.",
        risk=(
            "Unneeded services increase attack surface and allow lateral movement or data exfiltration over "
            "unexpected protocols."),
        remediation=(
            "Use the policy's traffic logs or FortiView to see which services are really used, then:\n\n"
            "config firewall policy\n"
            "    edit <id>\n"
            "        set service \"HTTPS\" \"DNS\"\n"
            "    next\n"
            "end"),
        refs=["policy"],
    ),
    "POL-004": dict(
        summary="A policy allows any source address to any destination address.",
        risk_summary="The policy does not restrict who can talk to what.",
        fix_summary="Narrow the source and destination to specific address objects.",
        description="Both srcaddr and dstaddr are 'all', so only the interfaces and services limit the policy.",
        risk=(
            "Broad address matching weakens segmentation and makes it hard to tell what the policy is for. "
            "Outbound internet policies with destination 'all' are common, but the source should be specific."),
        remediation=(
            "config firewall policy\n"
            "    edit <id>\n"
            "        set srcaddr \"<internal-subnet>\"\n"
            "        set dstaddr \"<destination-object>\"\n"
            "    next\n"
            "end"),
        refs=["policy"],
    ),
    "POL-005": dict(
        summary="Traffic logging is disabled on an allow policy.",
        risk_summary="Permitted connections through this policy leave no record.",
        fix_summary="Set logtraffic to all (or utm at minimum).",
        description=(
            "logtraffic is 'disable', so no traffic or security events are logged for connections that "
            "match this policy."),
        risk=(
            "Allowed traffic is exactly what an attacker uses. Without logs, intrusions, data exfiltration "
            "and misuse through this policy cannot be detected or investigated."),
        remediation=(
            "config firewall policy\n"
            "    edit <id>\n"
            "        set logtraffic all\n"
            "    next\n"
            "end"),
        refs=["policy-logging"],
    ),
    "POL-006": dict(
        summary="Internet traffic is allowed without any security profiles.",
        risk_summary="Malware, exploits and malicious sites are not inspected or blocked.",
        fix_summary="Apply IPS, antivirus, web filter and application control as appropriate.",
        description=(
            "The policy passes traffic to or from an internet-facing interface but has no antivirus, IPS, "
            "web filter, DNS filter or application control profile, so the FortiGate acts only as a "
            "stateful packet filter."),
        risk=(
            "Without inspection, exploit attempts against published servers, malware downloads and "
            "command-and-control traffic pass unchecked, and the FortiGuard licences are not used."),
        remediation=(
            "config firewall policy\n"
            "    edit <id>\n"
            "        set utm-status enable\n"
            "        set ssl-ssh-profile \"certificate-inspection\"\n"
            "        set ips-sensor \"default\"\n"
            "        set av-profile \"default\"\n"
            "        set webfilter-profile \"default\"\n"
            "        set application-list \"default\"\n"
            "    next\n"
            "end\n\n"
            "Inbound policies to published servers should have at least IPS. Full benefit needs SSL deep "
            "inspection, which requires distributing a CA certificate to clients."),
        refs=["security-profiles"],
    ),
    "POL-007": dict(
        summary="A policy uses the 'any' interface.",
        risk_summary="The policy may match traffic on interfaces it was not meant for.",
        fix_summary="Use specific interfaces or zones.",
        description=(
            "srcintf or dstintf is 'any'. The policy then matches across every interface, including "
            "internet-facing ones and interfaces added later."),
        risk=(
            "'any' policies can unintentionally permit traffic from the internet or between segments, and "
            "they make policy behaviour harder to reason about."),
        remediation=(
            "config firewall policy\n"
            "    edit <id>\n"
            "        set srcintf \"<interface-or-zone>\"\n"
            "        set dstintf \"<interface-or-zone>\"\n"
            "    next\n"
            "end"),
        refs=["policy"],
    ),
    "POL-008": dict(
        summary="The policy list contains disabled policies.",
        risk_summary="Old rules clutter the rule base and can be re-enabled by mistake.",
        fix_summary="Review and delete policies that are no longer needed.",
        description="Disabled policies have no effect but remain in the configuration.",
        risk=(
            "Low risk. Unused rules make reviews harder, hide intent, and can be switched back on by mistake "
            "during troubleshooting."),
        remediation=(
            "Confirm with the owner, then delete:\n\n"
            "config firewall policy\n"
            "    delete <id>\n"
            "end"),
        refs=["policy"],
    ),

    # ---------------------------------------------------------------- VIPs
    "VIP-001": dict(
        summary="A virtual IP maps all ports to an internal host (one-to-one NAT).",
        risk_summary="Every service on the internal host may be reachable from outside.",
        fix_summary="Enable port forwarding and publish only the required ports.",
        description=(
            "Without 'portforward', a VIP translates every port of the external address to the internal "
            "server. What is actually allowed then depends entirely on the firewall policy's service list."),
        risk=(
            "If the matching policy allows broad services (or later changes to do so), management, file "
            "sharing or database ports on the server become internet-facing. This VIP is rated lower when no "
            "enabled policy uses it."),
        remediation=(
            "config firewall vip\n"
            "    edit \"<vip>\"\n"
            "        set portforward enable\n"
            "        set protocol tcp\n"
            "        set extport 443\n"
            "        set mappedport 443\n"
            "    next\n"
            "end\n\n"
            "Remove VIPs that are no longer used."),
        refs=["vip"],
    ),
    "VIP-002": dict(
        summary="A sensitive service (such as RDP, SMB, SSH or a database) is published through a VIP.",
        risk_summary="These services are prime targets for brute force and exploitation from the internet.",
        fix_summary="Stop publishing the service; provide access through VPN or ZTNA instead.",
        description=(
            "The VIP forwards a port commonly used for remote administration, file sharing or databases to "
            "an internal host. This VIP is rated lower when no enabled policy uses it."),
        risk=(
            "Internet-exposed RDP, SMB, SSH and database ports are scanned constantly and are a leading "
            "initial access vector for ransomware, through password spraying and through vulnerabilities "
            "such as BlueKeep (RDP) and EternalBlue (SMB)."),
        remediation=(
            "1. Remove the VIP and its policy, and give users access over VPN (with MFA) or ZTNA.\n"
            "2. If it truly must stay, restrict the policy's source to known addresses and apply IPS:\n\n"
            "config firewall policy\n"
            "    edit <id>\n"
            "        set srcaddr \"<known-partner-addresses>\"\n"
            "        set ips-sensor \"default\"\n"
            "        set logtraffic all\n"
            "    next\n"
            "end"),
        refs=["vip", "policy"],
    ),
}

EMPTY = dict(summary="", risk_summary="", fix_summary="", description="", risk="", remediation="", refs=[])


def lookup(check_id: str) -> dict:
    """Knowledge-base entry for a check, with reference keys resolved to [{'title','url'}]."""
    entry = dict(EMPTY, **KB.get(check_id, {}))
    seen, refs = set(), []
    for key in entry.pop("refs"):
        for title, url in REFS.get(key, []):
            if url not in seen:
                seen.add(url)
                refs.append({"title": title, "url": url})
    entry["references"] = refs
    return entry
