#!/usr/bin/env python3
"""
fortigate_audit.py - Offline security review of FortiGate (FortiOS) configuration files.

Usage examples:
    python fortigate_audit.py backup.conf
    python fortigate_audit.py fw1.conf fw2.conf --min-severity medium
    python fortigate_audit.py *.conf --format csv -o findings.csv
    python fortigate_audit.py fw1.conf --format json --fail-on high     (exit code 1 if any high/critical)

Notes:
  * Reads configuration backups or "show" output. Nothing is sent anywhere.
  * FortiOS leaves out settings that are at their default value, so a missing setting
    is assumed to have its FortiOS 7.x default. A "show full-configuration" export
    gives the most accurate results.
  * Findings are pointers for a human reviewer, not a verdict: check each one
    in context before changing anything.
"""
from __future__ import annotations

import argparse
import csv
import glob
import io
import json
import os
import re
import shlex
import sys
import textwrap
from dataclasses import asdict, dataclass, field

import fortigate_kb as kb

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Oldest FortiOS branch you still treat as supported. Update to match Fortinet's lifecycle page.
MIN_SUPPORTED_BRANCH = (7, 2)

WEAK_TLS = {"sslv3", "tlsv1", "tlsv1-0", "tlsv1-1", "tls1-0", "tls1-1"}
WEAK_DH_GROUPS = {"1", "2", "5"}
ANY_ADDR = {"all", "all6", "any"}
SECURITY_PROFILE_KEYS = (
    "av-profile", "webfilter-profile", "ips-sensor", "application-list", "dnsfilter-profile",
    "file-filter-profile", "emailfilter-profile", "dlp-profile", "dlp-sensor", "waf-profile",
    "casb-profile", "videofilter-profile", "profile-group",
)
RISKY_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 69: "TFTP", 135: "MS-RPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS/SMB", 161: "SNMP", 389: "LDAP",
    445: "SMB", 1433: "MS SQL", 1521: "Oracle DB", 2049: "NFS", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM",
    6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
}


# --------------------------------------------------------------------------- parser

class Block:
    """A 'config' section or an 'edit' entry: its settings, edit entries and nested configs."""

    __slots__ = ("name", "settings", "edits", "configs")

    def __init__(self, name: str = ""):
        self.name = name
        self.settings: dict[str, list[str]] = {}
        self.edits: dict[str, Block] = {}
        self.configs: dict[str, Block] = {}

    def raw(self, key: str, default: str = "") -> str:
        vals = self.settings.get(key)
        return " ".join(vals) if vals else default

    def get(self, key: str, default: str = "") -> str:
        """Setting value, lower-cased, for comparisons."""
        return self.raw(key, default).lower()

    def items(self, key: str) -> list[str]:
        return [v.lower() for v in self.settings.get(key, [])]


def _open_quote(s: str) -> bool:
    return re.sub(r"\\.", "", s, flags=re.S).count('"') % 2 == 1


def _logical_lines(text: str):
    """Yield one command per item, joining quoted values that span lines (certificates, scripts)."""
    buf = None
    for raw in text.splitlines():
        if buf is not None:
            buf += "\n" + raw
        else:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            buf = line
        if _open_quote(buf):
            continue
        yield buf
        buf = None
    if buf:
        yield buf


def _split(line: str) -> list[str]:
    lex = shlex.shlex(line, posix=True)
    lex.whitespace_split = True
    lex.quotes = '"'
    lex.escapedquotes = '"'
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:
        return line.split()


def _pop_to(stack: list, kind: str) -> None:
    for i in range(len(stack) - 1, 0, -1):
        if stack[i][0] == kind:
            del stack[i:]
            return


def parse_config(text: str) -> Block:
    root = Block("root")
    stack: list[tuple[str, Block]] = [("root", root)]
    for line in _logical_lines(text):
        toks = _split(line)
        if not toks:
            continue
        cmd, args = toks[0].lower(), toks[1:]
        cur = stack[-1][1]
        if cmd == "config" and args:
            name = " ".join(args).lower()
            stack.append(("config", cur.configs.setdefault(name, Block(name))))
        elif cmd == "edit" and args:
            stack.append(("edit", cur.edits.setdefault(args[0], Block(args[0]))))
        elif cmd == "set" and args:
            cur.settings[args[0].lower()] = args[1:]
        elif cmd == "append" and args:
            cur.settings.setdefault(args[0].lower(), []).extend(args[1:])
        elif cmd == "unset" and args:
            cur.settings.pop(args[0].lower(), None)
        elif cmd == "next":
            _pop_to(stack, "edit")
        elif cmd == "end":
            _pop_to(stack, "config")
    return root


def find_sections(root: Block, path: str) -> list[tuple[str, Block]]:
    """Find a config section at top level, under 'config global' and in every VDOM."""
    scopes = [("", root)]
    if "global" in root.configs:
        scopes.append(("global", root.configs["global"]))
    if "vdom" in root.configs:
        scopes.extend(root.configs["vdom"].edits.items())
    return [(scope, blk.configs[path]) for scope, blk in scopes if path in blk.configs]


# --------------------------------------------------------------------------- helpers

@dataclass
class Finding:
    file: str
    severity: str
    check_id: str
    title: str
    location: str
    detail: str              # evidence: what was found on this device
    recommendation: str      # quick fix for this instance
    # From the knowledge base (fortigate_kb.py):
    summary: str = ""        # short description
    risk_summary: str = ""   # short risk
    fix_summary: str = ""    # short remediation
    description: str = ""    # detailed description
    risk: str = ""           # detailed risk
    remediation: str = ""    # detailed remediation, with CLI examples
    references: list = field(default_factory=list)  # [{"title": ..., "url": ...}]


def _int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _loc(scope: str, path: str, edit: str | None = None, label: str = "") -> str:
    s = f"[vdom {scope}] " if scope and scope != "global" else ""
    s += path
    if edit is not None:
        s += f" > {edit}"
    if label and label != edit:
        s += f' ("{label}")'
    return s


def _ports(values: list[str]) -> set[int]:
    ports: set[int] = set()
    for v in values:
        for part in v.split(","):
            lo, _, hi = part.partition("-")
            try:
                a = int(lo)
                b = int(hi) if hi else a
            except ValueError:
                continue
            ports.update(range(max(a, 0), min(b, 65535) + 1))
    return ports


def _weak_proposals(proposals: list[str]) -> tuple[list[str], bool]:
    """Return (weak proposals, any_broken). Broken = DES/3DES/NULL/MD5; weak = SHA1."""
    weak, broken = [], False
    for prop in proposals:
        enc, _, integ = prop.partition("-")
        if enc in ("des", "3des", "null") or integ in ("md5", "prfmd5"):
            weak.append(prop)
            broken = True
        elif integ in ("sha1", "prfsha1"):
            weak.append(prop)
    return weak, broken


# --------------------------------------------------------------------------- checks

class Auditor:
    def __init__(self, filename: str, text: str):
        self.file = filename
        self.text = text
        self.root = parse_config(text)
        self.findings: list[Finding] = []
        self.meta = {"hostname": "", "model": "", "version": "", "build": ""}
        self.sslvpn_enabled = False
        self.wan = self._wan_interfaces()

    def add(self, severity, check_id, title, location, detail, fix):
        info = kb.lookup(check_id)
        info["fix_summary"] = info["fix_summary"] or fix
        self.findings.append(Finding(self.file, severity, check_id, title, location, detail, fix, **info))

    def find(self, path: str):
        return find_sections(self.root, path)

    def run(self) -> list[Finding]:
        for check in (
            self.check_firmware, self.check_global, self.check_password_policy, self.check_admins,
            self.check_interfaces, self.check_snmp, self.check_time_and_updates, self.check_logging,
            self.check_sslvpn, self.check_ipsec, self.check_users, self.check_policies, self.check_vips,
        ):
            check()
        return self.findings

    def _wan_interfaces(self) -> set[str]:
        wan = {"virtual-wan-link", "sd-wan"}
        for _, sect in self.find("system interface"):
            for name, iface in sect.edits.items():
                if iface.get("role") == "wan" or name.lower().startswith("wan"):
                    wan.add(name.lower())
        for path in ("system sdwan", "system virtual-wan-link"):
            for _, sect in self.find(path):
                if "zone" in sect.configs:
                    wan.update(n.lower() for n in sect.configs["zone"].edits)
                if "members" in sect.configs:
                    for m in sect.configs["members"].edits.values():
                        wan.update(m.items("interface"))
        return wan

    # ---- firmware
    def check_firmware(self):
        m = re.search(r"^#config-version=(.+?)-(\d+)\.(\d+)\.(\d+)-FW-build(\d+)", self.text, re.M)
        if not m:
            self.add("info", "GEN-001", "Firmware version not found", "file header",
                     "No '#config-version=' header, so the FortiOS version could not be checked.",
                     "Audit a full configuration backup, which includes the version header.")
            return
        model, major, minor, patch, build = m.groups()
        version = f"{major}.{minor}.{patch}"
        self.meta.update(model=model, version=version, build=build)
        if (int(major), int(minor)) < MIN_SUPPORTED_BRANCH:
            self.add("high", "GEN-002", "FortiOS branch may be out of support", "file header",
                     f"FortiOS {version} is older than the {MIN_SUPPORTED_BRANCH[0]}.{MIN_SUPPORTED_BRANCH[1]} "
                     "branch; older branches stop receiving security fixes.",
                     "Confirm against Fortinet's product lifecycle page and upgrade to a supported branch.")
        self.add("info", "GEN-003", "Confirm firmware is fully patched", "file header",
                 f"Model {model}, FortiOS {version} build {build}. FortiOS regularly receives critical "
                 "advisories, several exploited in the wild (notably SSL-VPN and admin interface flaws).",
                 "Check this version against the Fortinet PSIRT advisories and apply the latest patch.")

    # ---- system global
    def check_global(self):
        for scope, g in self.find("system global"):
            where = _loc(scope, "system global")
            self.meta["hostname"] = self.meta["hostname"] or g.raw("hostname")

            timeout = _int(g.get("admintimeout"), 5)
            if timeout > 15:
                self.add("medium", "GLB-001", "Long admin idle timeout", where,
                         f"admintimeout is {timeout} minutes, so idle admin sessions stay open.",
                         "set admintimeout 10 (or lower)")
            if g.get("strong-crypto") == "disable":
                self.add("high", "GLB-002", "Strong cryptography disabled", where,
                         "strong-crypto is disabled, allowing weak ciphers and protocols for HTTPS/SSH admin.",
                         "set strong-crypto enable")
            weak = [v for v in g.items("admin-https-ssl-versions") if v in WEAK_TLS]
            if weak:
                self.add("medium", "GLB-003", "Legacy TLS allowed on the admin GUI", where,
                         f"admin-https-ssl-versions includes {', '.join(weak)}.",
                         "set admin-https-ssl-versions tlsv1-2 tlsv1-3")
            minp = g.get("ssl-min-proto-version")
            if minp in WEAK_TLS:
                self.add("medium", "GLB-004", "Legacy TLS minimum version", where,
                         f"ssl-min-proto-version is {minp} (applies to TLS connections the FortiGate makes).",
                         "set ssl-min-proto-version TLSv1-2")
            if g.get("admin-https-redirect") == "disable":
                self.add("low", "GLB-005", "HTTP admin is not redirected to HTTPS", where,
                         "admin-https-redirect is disabled; if HTTP admin is allowed, credentials travel in cleartext.",
                         "set admin-https-redirect enable")
            thr = _int(g.get("admin-lockout-threshold"), 3)
            dur = _int(g.get("admin-lockout-duration"), 60)
            if thr > 5 or dur < 60:
                self.add("low", "GLB-006", "Weak admin lockout settings", where,
                         f"Admins are locked out after {thr} failed logins for {dur} seconds.",
                         "set admin-lockout-threshold 3 and set admin-lockout-duration 300 (or more)")
            if g.get("admin-maintainer", "enable") != "disable":
                self.add("low", "GLB-007", "Maintainer account enabled", where,
                         "The 'maintainer' account (on by default) lets anyone at the physical console "
                         "reset the admin password shortly after a reboot.",
                         "If physical access is not controlled: set admin-maintainer disable "
                         "(keep another recovery route).")
            if g.get("pre-login-banner", "disable") != "enable":
                self.add("low", "GLB-008", "No pre-login warning banner", where,
                         "No legal or warning banner is shown before admin login.",
                         "set pre-login-banner enable, then edit the replacement message.")
            if g.get("private-data-encryption", "disable") != "enable":
                self.add("low", "GLB-009", "Private data encryption disabled", where,
                         "Secrets in the configuration (pre-shared keys, passwords) are encrypted with a "
                         "fixed default key, so a leaked backup is easier to decrypt.",
                         "set private-data-encryption enable and keep the key somewhere safe.")
            if g.get("ssl-static-key-ciphers", "enable") != "disable":
                self.add("low", "GLB-010", "Static-key ciphers allowed", where,
                         "ssl-static-key-ciphers is enabled: RSA key exchange without forward secrecy is accepted.",
                         "set ssl-static-key-ciphers disable")
            sport = _int(g.get("admin-sport"), 443)
            sshport = _int(g.get("admin-ssh-port"), 22)
            if sport == 443 or sshport == 22:
                self.add("info", "GLB-011", "Admin services on default ports", where,
                         f"HTTPS admin on {sport}, SSH admin on {sshport}.",
                         "Optional: non-default ports reduce opportunistic scanning. They do not replace "
                         "trusted hosts or local-in policies.")

    def check_password_policy(self):
        sections = self.find("system password-policy")
        pp = sections[0][1] if sections else None
        if pp is None or pp.get("status", "disable") != "enable":
            self.add("medium", "PWD-001", "Admin password policy not enforced", "system password-policy",
                     "No password policy is enabled, so admin passwords have no length or complexity rules.",
                     "set status enable, set minimum-length 12 (or more) and complexity requirements.")
            return
        minlen = _int(pp.get("minimum-length"), 8)
        if minlen < 12:
            self.add("low", "PWD-002", "Short minimum password length", "system password-policy",
                     f"minimum-length is {minlen}.", "set minimum-length 12 (or more)")

    def check_admins(self):
        for scope, sect in self.find("system admin"):
            for name, a in sect.edits.items():
                where = _loc(scope, "system admin", name)
                profile = a.get("accprofile")
                is_super = profile == "super_admin"
                remote = a.get("remote-auth") == "enable"
                hosts = [" ".join(v) for k, v in a.settings.items() if re.fullmatch(r"(ip6-)?trusthost\d+", k)]
                restricted = [h for h in hosts if h not in ("0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0")]
                if not restricted:
                    self.add("high" if is_super else "medium", "ADM-001", "Admin login allowed from any address",
                             where, f"Admin '{name}' (profile {profile or 'unknown'}) has no trusted hosts.",
                             "Set trusthost1..n to the management networks only.")
                if a.get("two-factor", "disable") == "disable":
                    if remote:
                        self.add("low", "ADM-005", "Admin MFA depends on remote server", where,
                                 f"Admin '{name}' uses remote authentication without FortiGate two-factor.",
                                 "Confirm the RADIUS/LDAP/SAML server enforces MFA.")
                    else:
                        self.add("high" if is_super else "medium", "ADM-002", "Admin account without MFA",
                                 where, f"Local admin '{name}' has no two-factor authentication.",
                                 "set two-factor fortitoken (or email / fortitoken-cloud).")
                if not remote and "password" not in a.settings:
                    self.add("high", "ADM-003", "Admin account may have no password", where,
                             f"Admin '{name}' has no password set in the configuration.",
                             "Set a strong password, or confirm the export excluded it.")
                if name.lower() == "admin":
                    self.add("low", "ADM-004", "Default 'admin' account name in use", where,
                             "The well-known default admin name is the first one attackers try.",
                             "Create a named admin per person, then delete 'admin' (FortiOS cannot rename accounts).")

    def check_interfaces(self):
        for scope, sect in self.find("system interface"):
            for name, iface in sect.edits.items():
                access = set(iface.items("allowaccess"))
                if not access:
                    continue
                where = _loc(scope, "system interface", name)
                is_wan = name.lower() in self.wan
                clear = sorted(access & {"http", "telnet"})
                if clear:
                    self.add("high" if is_wan else "medium", "IF-001", "Cleartext admin protocol enabled",
                             where, f"allowaccess includes {', '.join(clear)}"
                             + (" on an internet-facing interface." if is_wan else "."),
                             "Remove http and telnet from allowaccess; use https and ssh.")
                mgmt = sorted(access & {"https", "ssh", "snmp"})
                if is_wan and mgmt:
                    self.add("high", "IF-002", "Admin access on an internet-facing interface", where,
                             f"allowaccess includes {', '.join(mgmt)} on a WAN interface.",
                             "Remove admin access from WAN interfaces; manage over a dedicated network or VPN. "
                             "If unavoidable, restrict with trusted hosts and a local-in policy.")
                if is_wan and "ping" in access:
                    self.add("low", "IF-003", "Ping allowed on an internet-facing interface", where,
                             "The interface answers ICMP echo from the internet.",
                             "Remove ping from allowaccess unless it is needed for monitoring.")

    def check_snmp(self):
        for scope, sect in self.find("system snmp community"):
            for cid, c in sect.edits.items():
                if c.get("status") == "disable":
                    continue
                cname = c.raw("name")
                where = _loc(scope, "system snmp community", cid, cname)
                if cname.lower() in {"public", "private", "community", "snmp"}:
                    self.add("high", "SNMP-001", "Default or guessable SNMP community", where,
                             f"Community name '{cname}' is a common default.",
                             "Use SNMPv3 or a long random community name.")
                hosts = c.configs.get("hosts")
                open_hosts = (hosts is None or not hosts.edits
                              or any(h.get("ip", "0.0.0.0 0.0.0.0") in ("0.0.0.0 0.0.0.0", "0.0.0.0/0")
                                     for h in hosts.edits.values()))
                if open_hosts:
                    self.add("medium", "SNMP-002", "SNMP community not restricted to hosts", where,
                             "The community accepts queries from any address.",
                             "Add the SNMP managers' addresses under 'config hosts'.")
                self.add("low", "SNMP-003", "SNMPv1/v2c in use", where,
                         "v1/v2c send the community in cleartext and have no encryption.",
                         "Move to SNMPv3 with authPriv.")
        for scope, sect in self.find("system snmp user"):
            for name, u in sect.edits.items():
                where = _loc(scope, "system snmp user", name)
                level = u.get("security-level", "no-auth-no-priv")
                if level == "no-auth-no-priv":
                    self.add("high", "SNMP-004", "SNMPv3 user without authentication", where,
                             "security-level is no-auth-no-priv.", "set security-level auth-priv")
                elif level == "auth-no-priv":
                    self.add("medium", "SNMP-006", "SNMPv3 user without encryption", where,
                             "security-level is auth-no-priv.", "set security-level auth-priv")
                if u.get("priv-proto") == "des" or u.get("auth-proto") == "md5":
                    self.add("medium", "SNMP-005", "Weak SNMPv3 algorithms", where,
                             f"auth-proto {u.get('auth-proto', 'sha')}, priv-proto {u.get('priv-proto', 'aes')}.",
                             "Use auth-proto sha256 (or stronger) and priv-proto aes256.")

    def check_time_and_updates(self):
        for scope, s in self.find("system ntp"):
            if s.get("ntpsync") == "disable":
                self.add("low", "NTP-001", "NTP synchronisation disabled", _loc(scope, "system ntp"),
                         "Without time sync, log timestamps and certificate checks can be unreliable.",
                         "set ntpsync enable")
        for scope, s in self.find("system autoupdate schedule"):
            if s.get("status") == "disable":
                self.add("medium", "UPD-001", "Scheduled FortiGuard updates disabled",
                         _loc(scope, "system autoupdate schedule"),
                         "AV/IPS signatures are not updated automatically.",
                         "set status enable and choose a frequency.")

    def check_logging(self):
        remote = False
        for path in ("log fortianalyzer setting", "log fortianalyzer2 setting", "log fortianalyzer3 setting",
                     "log fortianalyzer-cloud setting", "log fortiguard setting",
                     "log syslogd setting", "log syslogd2 setting", "log syslogd3 setting",
                     "log syslogd4 setting"):
            for scope, s in self.find(path):
                if s.get("status") != "enable":
                    continue
                remote = True
                if path.startswith("log syslogd") and s.get("enc-algorithm", "disable") == "disable":
                    self.add("low", "LOG-002", "Syslog sent unencrypted", _loc(scope, path),
                             f"Logs go to {s.raw('server') or 'a syslog server'} without TLS.",
                             "set mode reliable and set enc-algorithm high (TLS), if the server supports it.")
        if not remote:
            self.add("medium", "LOG-001", "No remote logging configured", "log settings",
                     "No FortiAnalyzer, FortiGuard cloud or syslog destination is enabled; logs are only "
                     "kept locally and can be lost or altered.",
                     "Send logs to FortiAnalyzer, a SIEM or a syslog server.")
        settings = self.find("log setting")
        if not any(s.get("fwpolicy-implicit-log") == "enable" for _, s in settings):
            self.add("low", "LOG-003", "Implicit deny traffic not logged", "log setting",
                     "Traffic dropped by the implicit deny rule is not logged.",
                     "set fwpolicy-implicit-log enable (watch log volume).")

    def check_sslvpn(self):
        for scope, s in self.find("vpn ssl settings"):
            if s.get("status") == "disable" or not s.items("source-interface"):
                continue
            self.sslvpn_enabled = True
            where = _loc(scope, "vpn ssl settings")
            self.add("low", "SSLVPN-001", "SSL-VPN enabled", where,
                     f"SSL-VPN listens on {', '.join(s.settings.get('source-interface', []))} "
                     f"port {s.raw('port') or '443'}.",
                     "Keep firmware patched, require MFA for every VPN user, restrict source addresses "
                     "where possible, and consider IPsec VPN or ZTNA instead.")
            minp = s.get("ssl-min-proto-ver", "tls1-2")
            if minp in WEAK_TLS:
                self.add("medium", "SSLVPN-002", "SSL-VPN allows legacy TLS", where,
                         f"ssl-min-proto-ver is {minp}.", "set ssl-min-proto-ver tls1-2")
            cert = s.get("servercert", "fortinet_factory")
            if cert in ("fortinet_factory", "self-sign"):
                self.add("medium", "SSLVPN-003", "SSL-VPN uses the factory certificate", where,
                         f"servercert is '{cert}'; users cannot verify the server and are trained to "
                         "click through certificate warnings.",
                         "Install a certificate from a trusted CA and set servercert to it.")
            if s.get("algorithm") == "low":
                self.add("medium", "SSLVPN-004", "SSL-VPN allows weak ciphers", where,
                         "algorithm is 'low'.", "set algorithm high")
            idle = _int(s.get("idle-timeout"), 300)
            if idle == 0 or idle > 3600:
                self.add("low", "SSLVPN-005", "Long SSL-VPN idle timeout", where,
                         "idle-timeout is " + ("disabled." if idle == 0 else f"{idle} seconds."),
                         "set idle-timeout 900 (or lower)")

    def check_ipsec(self):
        for path in ("vpn ipsec phase1-interface", "vpn ipsec phase1"):
            for scope, sect in self.find(path):
                for name, p in sect.edits.items():
                    where = _loc(scope, path, name)
                    weak, broken = _weak_proposals(p.items("proposal"))
                    if weak:
                        self.add("high" if broken else "medium", "IPSEC-001", "Weak IKE phase 1 proposals",
                                 where, f"proposal includes {', '.join(weak)}.",
                                 "Use AES-GCM or AES with SHA-256 or stronger, e.g. aes256gcm-prfsha384.")
                    weak_g = sorted(set(p.items("dhgrp")) & WEAK_DH_GROUPS)
                    if weak_g:
                        self.add("medium", "IPSEC-002", "Weak Diffie-Hellman groups (phase 1)", where,
                                 f"dhgrp includes {', '.join(weak_g)}.", "Use DH groups 14 or higher (19-21 preferred).")
                    ike = p.get("ike-version", "1")
                    if ike == "1" and p.get("mode", "main") == "aggressive" and p.get("authmethod", "psk") == "psk":
                        self.add("high", "IPSEC-003", "IKEv1 aggressive mode with pre-shared key", where,
                                 "Aggressive mode exposes a hash of the PSK that can be cracked offline.",
                                 "Use IKEv2 (or main mode) and certificates or a long random PSK.")
                    elif ike == "1":
                        self.add("low", "IPSEC-004", "IKEv1 in use", where,
                                 "The tunnel uses IKEv1.", "set ike-version 2 where the peer supports it.")
        for path in ("vpn ipsec phase2-interface", "vpn ipsec phase2"):
            for scope, sect in self.find(path):
                for name, p in sect.edits.items():
                    where = _loc(scope, path, name)
                    weak, broken = _weak_proposals(p.items("proposal"))
                    if weak:
                        self.add("high" if broken else "medium", "IPSEC-005", "Weak IPsec phase 2 proposals",
                                 where, f"proposal includes {', '.join(weak)}.",
                                 "Use AES-GCM or AES with SHA-256 or stronger.")
                    if p.get("pfs") == "disable":
                        self.add("medium", "IPSEC-006", "Perfect forward secrecy disabled", where,
                                 "pfs is disabled for this phase 2.", "set pfs enable with a strong dhgrp.")
                    weak_g = sorted(set(p.items("dhgrp")) & WEAK_DH_GROUPS)
                    if weak_g and p.get("pfs") != "disable":
                        self.add("medium", "IPSEC-007", "Weak Diffie-Hellman groups (phase 2)", where,
                                 f"dhgrp includes {', '.join(weak_g)}.", "Use DH groups 14 or higher.")

    def check_users(self):
        for scope, sect in self.find("user local"):
            no_mfa = [n for n, u in sect.edits.items()
                      if u.get("status") != "disable" and u.get("type", "password") == "password"
                      and u.get("two-factor", "disable") == "disable"]
            if no_mfa:
                shown = ", ".join(no_mfa[:10]) + (f" (+{len(no_mfa) - 10} more)" if len(no_mfa) > 10 else "")
                self.add("medium" if self.sslvpn_enabled else "low", "USR-001",
                         "Local users without MFA", _loc(scope, "user local"),
                         f"{len(no_mfa)} local user(s) have no two-factor: {shown}."
                         + (" SSL-VPN is enabled, so these may be VPN logins." if self.sslvpn_enabled else ""),
                         "Enable two-factor for every user who can log in remotely.")

    def check_policies(self):
        for path in ("firewall policy", "firewall policy6"):
            for scope, sect in self.find(path):
                disabled = 0
                for pid, p in sect.edits.items():
                    if p.get("status") == "disable":
                        disabled += 1
                        continue
                    if p.get("action", "deny") != "accept":
                        continue
                    where = _loc(scope, path, pid, p.raw("name"))
                    src = set(p.items("srcaddr") + p.items("srcaddr6"))
                    dst = set(p.items("dstaddr") + p.items("dstaddr6"))
                    svc = set(p.items("service"))
                    sintf, dintf = set(p.items("srcintf")), set(p.items("dstintf"))
                    any_src, any_dst = bool(src & ANY_ADDR), bool(dst & ANY_ADDR)
                    any_svc = "all" in svc
                    from_wan = bool(sintf & self.wan) or "any" in sintf
                    to_wan = bool(dintf & self.wan)
                    flow = f"{'/'.join(sorted(sintf)) or '?'} -> {'/'.join(sorted(dintf)) or '?'}"

                    if any_src and any_dst and any_svc:
                        self.add("critical" if from_wan else "high", "POL-001", "Any-to-any allow policy", where,
                                 f"{flow}: source all, destination all, service ALL.",
                                 "Replace with policies listing the specific sources, destinations and services needed.")
                    elif from_wan and any_src and any_svc:
                        self.add("high", "POL-002", "All services allowed from any internet source", where,
                                 f"{flow}: any internet source can reach {', '.join(sorted(dst))} on all ports.",
                                 "Limit the service to what is published, and the source where possible.")
                    else:
                        if any_svc:
                            self.add("medium", "POL-003", "Policy allows ALL services", where,
                                     f"{flow}: service ALL.", "List only the services required.")
                        if any_src and any_dst:
                            self.add("medium", "POL-004", "Policy allows any source to any destination", where,
                                     f"{flow}: source all, destination all.",
                                     "Narrow source and destination addresses.")
                    if p.get("logtraffic") == "disable":
                        self.add("medium", "POL-005", "Logging disabled on allow policy", where,
                                 f"{flow}: logtraffic is disabled.", "set logtraffic all (or utm)")
                    if (from_wan or to_wan) and not any(k in p.settings for k in SECURITY_PROFILE_KEYS):
                        self.add("low", "POL-006", "Internet traffic without security profiles", where,
                                 f"{flow}: no AV, IPS, web filter or application control profile applied.",
                                 "Apply the relevant security profiles (IPS at minimum) to internet-facing policies.")
                    if "any" in sintf or "any" in dintf:
                        self.add("low", "POL-007", "Policy uses the 'any' interface", where,
                                 f"{flow}.", "Use specific interfaces or zones.")
                if disabled:
                    self.add("info", "POL-008", "Disabled policies present", _loc(scope, path),
                             f"{disabled} disabled polic{'y' if disabled == 1 else 'ies'}.",
                             "Remove policies that are no longer needed to keep the rule base reviewable.")

    def check_vips(self):
        referenced: set[str] = set()
        for path in ("firewall policy", "firewall policy6"):
            for _, sect in self.find(path):
                for p in sect.edits.values():
                    if p.get("status") != "disable":
                        referenced.update(p.items("dstaddr"))
        for _, sect in self.find("firewall vipgrp"):
            for gname, grp in sect.edits.items():
                if gname.lower() in referenced:
                    referenced.update(grp.items("member"))

        for scope, sect in self.find("firewall vip"):
            for name, v in sect.edits.items():
                if v.get("type", "static-nat") not in ("static-nat", "server-load-balance"):
                    continue
                where = _loc(scope, "firewall vip", name)
                used = name.lower() in referenced
                note = "" if used else " Not referenced by any enabled policy, so not currently reachable."
                target = f"{v.raw('extip') or '?'} -> {v.raw('mappedip') or '?'}"
                if v.get("portforward") != "enable":
                    self.add("medium" if used else "low", "VIP-001", "VIP forwards all ports", where,
                             f"{target}: one-to-one NAT with no port restriction.{note}",
                             "Enable portforward and publish only the required ports.")
                    continue
                ports = _ports(v.items("extport")) | _ports(v.items("mappedport"))
                hits = sorted(p for p in RISKY_PORTS if p in ports)
                if hits:
                    named = ", ".join(f"{p} ({RISKY_PORTS[p]})" for p in hits)
                    self.add("high" if used else "low", "VIP-002", "Sensitive service published to the internet",
                             where, f"{target}: exposes {named}.{note}",
                             "Do not publish admin, database or file-sharing services; use a VPN instead.")


# --------------------------------------------------------------------------- output

NOTE = ("Missing settings are assumed to have their FortiOS 7.x default. Run against a "
        "'show full-configuration' export for best accuracy, and review each finding in context.")


CLI_START = ("config ", "get ", "execute ", "edit ", "set ", "unset ", "delete ", "end")


def is_cli_block(paragraph: str) -> bool:
    return paragraph.startswith(CLI_START)


def _wrap(text: str, indent: str, width: int = 100) -> list[str]:
    """Wrap prose paragraphs; keep CLI example blocks exactly as written."""
    lines: list[str] = []
    for para in text.split("\n\n"):
        if is_cli_block(para):
            lines.extend(indent + "    " + line for line in para.splitlines())
        else:
            for line in para.splitlines():
                hang = indent + "   " if re.match(r"\d+\.", line) else indent
                lines.extend(textwrap.wrap(line, width, initial_indent=indent, subsequent_indent=hang) or [indent])
        lines.append("")
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def render_text(results, detailed: bool = True) -> str:
    out = []
    for path, meta, findings in results:
        out.append("=" * 100)
        out.append(f"FortiGate configuration audit: {path}")
        out.append(f"Hostname: {meta['hostname'] or '-'}   Model: {meta['model'] or '-'}   "
                   f"FortiOS: {meta['version'] or '-'}{' build ' + meta['build'] if meta['build'] else ''}")
        counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
        out.append("Summary: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES))
        out.append("=" * 100)
        if not findings:
            out.append("No findings at the selected severity.")
        for f in findings:
            out.append("")
            out.extend(format_finding(f, detailed))
            if detailed:
                out.append("  " + "-" * 98)
        out.append("")
    out.append("Note: " + NOTE)
    return "\n".join(out) + "\n"


def format_finding(f: Finding, detailed: bool = True) -> list[str]:
    """One finding as plain-text lines: short fields, then (optionally) detailed text and links."""
    out = [f"[{f.severity.upper()}] {f.check_id}  {f.title}",
           f"  Location    : {f.location}",
           f"  Evidence    : {f.detail}",
           f"  Description : {f.summary or f.title}",
           f"  Risk        : {f.risk_summary or '-'}",
           f"  Remediation : {f.fix_summary or f.recommendation}"]
    if detailed:
        for label, text in (("Detailed description", f.description), ("Detailed risk", f.risk),
                            ("Detailed remediation", f.remediation)):
            if text:
                out.append(f"\n  {label}:")
                out.extend(_wrap(text, "    "))
        if f.references:
            out.append("\n  More information:")
            for r in f.references:
                out.extend((f"    - {r['title']}", f"      {r['url']}"))
    return out


def render_json(results) -> str:
    return json.dumps({
        "note": NOTE,
        "files": [{"file": p, "meta": m, "findings": [asdict(f) for f in fs]} for p, m, fs in results],
    }, indent=2) + "\n"


def render_csv(results) -> str:
    buf = io.StringIO()
    fields = list(Finding.__dataclass_fields__)
    writer = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for _, _, findings in results:
        for f in findings:
            row = asdict(f)
            row["references"] = " | ".join(f"{r['title']} <{r['url']}>" for r in f.references)
            writer.writerow(row)
    return buf.getvalue()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Report security weaknesses in FortiGate .conf files.")
    ap.add_argument("files", nargs="+", help="configuration files (wildcards allowed)")
    ap.add_argument("-f", "--format", choices=["text", "json", "csv", "html", "docx", "pdf"],
                    help="report format (default: text, or taken from the --output file extension). "
                         "html, docx and pdf need --output")
    ap.add_argument("-o", "--output", help="write the report to this file instead of the screen")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="info",
                    help="hide findings below this severity (default: info, show everything)")
    ap.add_argument("--fail-on", choices=SEVERITIES[:-1],
                    help="exit with code 1 if any finding is at or above this severity (for CI)")
    ap.add_argument("--brief", action="store_true",
                    help="text format only: leave out the detailed description, risk, remediation and links")
    args = ap.parse_args(argv)
    ext_formats = {".txt": "text", ".json": "json", ".csv": "csv", ".html": "html", ".htm": "html",
                   ".docx": "docx", ".pdf": "pdf"}
    if not args.format:
        args.format = ext_formats.get(os.path.splitext(args.output or "")[1].lower(), "text")
    if args.format in ("html", "docx", "pdf") and not args.output:
        ap.error(f"--format {args.format} needs --output <file>")

    paths = []
    for pattern in args.files:
        matches = glob.glob(pattern) if any(c in pattern for c in "*?[") else [pattern]
        paths.extend(sorted(matches) or [pattern])

    results, errors = [], 0
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            errors += 1
            continue
        if not re.search(r"^\s*config\s+\S", text, re.M):
            print(f"warning: {path} does not look like a FortiGate configuration", file=sys.stderr)
        auditor = Auditor(path, text)
        findings = [f for f in auditor.run() if SEV_RANK[f.severity] <= SEV_RANK[args.min_severity]]
        findings.sort(key=lambda f: (SEV_RANK[f.severity], f.check_id, f.location))
        results.append((path, auditor.meta, findings))

    if not results:
        return 2

    if args.format in ("html", "docx", "pdf"):
        import fortigate_reports as reports  # imported here: it imports this module
        target = args.output
        wanted = "." + args.format
        if os.path.splitext(target)[1].lower() not in ((wanted, ".htm") if wanted == ".html" else (wanted,)):
            target += wanted
        sev = f"Minimum severity: {args.min_severity}." if args.min_severity != "info" else ""
        try:
            reports.export(results, target, sev)
        except (OSError, reports.PdfError) as exc:
            print(f"error: could not write {target}: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {target}", file=sys.stderr)
        report = None
    elif args.format == "text":
        report = render_text(results, detailed=not args.brief)
    else:
        report = {"json": render_json, "csv": render_csv}[args.format](results)
    if report is None:
        pass
    elif args.output:
        with open(args.output, "w", encoding="utf-8-sig" if args.format == "csv" else "utf-8", newline="") as fh:
            fh.write(report)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        try:
            sys.stdout.reconfigure(errors="replace")  # non-ASCII names on a Windows console
        except AttributeError:
            pass
        sys.stdout.write(report)

    if args.fail_on:
        limit = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f.severity] <= limit for _, _, fs in results for f in fs):
            return 1
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
