#!/usr/bin/env python3
"""Offline network config auditor (Cisco IOS-style configs).

Reads one or more .cfg files, runs a set of rule-based checks, and prints
a markdown (or JSON) report with a score per device.

No third-party dependencies. Python 3.9+.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_WEIGHT = {"high": 10, "medium": 5, "low": 2}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    evidence: str
    recommendation: str


def _first_match(text: str, pattern: str) -> str | None:
    m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    return m.group(0).strip() if m else None


def check_telnet(text: str) -> list[Finding]:
    ev = _first_match(text, r"^\s*transport input .*telnet.*$")
    if ev:
        return [Finding(
            "VTY-TELNET", "high",
            "Telnet is allowed on VTY lines",
            ev,
            "Restrict VTY to SSH: 'transport input ssh' and 'ip ssh version 2'.",
        )]
    return []


def check_enable_secret(text: str) -> list[Finding]:
    if not re.search(r"^\s*enable secret\b", text, re.IGNORECASE | re.MULTILINE):
        return [Finding(
            "ENABLE-SECRET", "high",
            "No enable secret configured",
            "missing: enable secret",
            "Set a strong 'enable secret' (type 8/9 hash preferred over type 5).",
        )]
    return []


def check_plaintext_passwords(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in re.finditer(
        r"^\s*(?:username\s+\S+\s+password|password)\s+\d?\s*\S+\s*$",
        text, re.IGNORECASE | re.MULTILINE,
    ):
        line = m.group(0).strip()
        low = line.lower()
        if "password 7 " in low or "secret" in low:
            findings.append(Finding(
                "WEAK-PASSWORD", "high",
                "Type 7 obfuscated password (reversible)",
                line,
                "Migrate to 'secret' (type 8/9) or 'username X secret ...'.",
            ))
        else:
            findings.append(Finding(
                "PLAINTEXT-PASSWORD", "high",
                "Plaintext password in config",
                line,
                "Replace with 'secret' and enable 'service password-encryption' as a stop-gap.",
            ))
    return findings


def check_snmp(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in re.finditer(
        r"^\s*snmp-server\s+community\s+(\S+)(.*)$",
        text, re.IGNORECASE | re.MULTILINE,
    ):
        community, rest = m.group(1), m.group(2).upper()
        if "RO" in rest or "RW" in rest:
            sev = "high" if "RW" in rest else "medium"
            findings.append(Finding(
                "SNMP-COMMUNITY", sev,
                "SNMPv2 community string configured" + (" (RW!)" if "RW" in rest else ""),
                m.group(0).strip(),
                "Use SNMPv3 with authPriv; at minimum rotate the community and restrict with an ACL.",
            ))
    return findings


def check_http_server(text: str) -> list[Finding]:
    ev = _first_match(text, r"^\s*ip http server\s*$")
    if ev:
        return [Finding(
            "HTTP-SERVER", "medium",
            "Unencrypted HTTP management server enabled",
            ev,
            "Disable 'ip http server' unless required; prefer 'ip http secure-server'.",
        )]
    return []


def check_logging(text: str) -> list[Finding]:
    has_host = re.search(r"^\s*logging host\b", text, re.IGNORECASE | re.MULTILINE)
    has_buffered = re.search(r"^\s*logging buffered\b", text, re.IGNORECASE | re.MULTILINE)
    findings: list[Finding] = []
    if not has_host:
        findings.append(Finding(
            "LOGGING-HOST", "medium",
            "No remote syslog host configured",
            "missing: logging host",
            "Ship logs to a collector: 'logging host <ip>' and 'logging trap informational'.",
        ))
    if not has_buffered:
        findings.append(Finding(
            "LOGGING-BUFFER", "low",
            "No local log buffer configured",
            "missing: logging buffered",
            "Add 'logging buffered 16384' and 'service timestamps log datetime msec'.",
        ))
    return findings


def check_ntp(text: str) -> list[Finding]:
    if not re.search(r"^\s*ntp server\b", text, re.IGNORECASE | re.MULTILINE):
        return [Finding(
            "NTP", "low",
            "No NTP server configured",
            "missing: ntp server",
            "Configure NTP so logs and certificates have accurate timestamps.",
        )]
    return []


def check_vty_hardening(text: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"^\s*line vty", text, re.IGNORECASE | re.MULTILINE):
        if not re.search(r"^\s*access-class\b", text, re.IGNORECASE | re.MULTILINE):
            findings.append(Finding(
                "VTY-ACL", "medium",
                "VTY lines not restricted by an ACL",
                "missing under line vty: access-class",
                "Apply an ACL to VTY: 'access-class MGMT in' with management subnets only.",
            ))
    ev = _first_match(text, r"^\s*exec-timeout\s+0\s+0\s*$")
    if ev:
        findings.append(Finding(
            "VTY-TIMEOUT", "medium",
            "Idle sessions never time out (exec-timeout 0 0)",
            ev,
            "Set 'exec-timeout 10 0' (or 5 0) on console and VTY lines.",
        ))
    return findings


def check_aaa(text: str) -> list[Finding]:
    if not re.search(r"^\s*aaa new-model\b", text, re.IGNORECASE | re.MULTILINE):
        return [Finding(
            "AAA", "medium",
            "AAA is not enabled",
            "missing: aaa new-model",
            "Enable 'aaa new-model' and centralize auth (TACACS+/RADIUS) or at least local secret.",
        )]
    return []


def check_banner(text: str) -> list[Finding]:
    if not re.search(r"^\s*banner\s+(motd|login)\b", text, re.IGNORECASE | re.MULTILINE):
        return [Finding(
            "BANNER", "low",
            "No login banner",
            "missing: banner motd",
            "Add a 'banner motd' with an authorized-access notice.",
        )]
    return []


def check_discovery(text: str) -> list[Finding]:
    findings: list[Finding] = []
    if not re.search(r"^\s*no cdp run\b", text, re.IGNORECASE | re.MULTILINE):
        findings.append(Finding(
            "CDP", "low",
            "CDP is not disabled globally",
            "missing: no cdp run",
            "Disable CDP on edge/uplink ports or globally with 'no cdp run' if not needed.",
        ))
    return findings


def check_switchports(text: str) -> list[Finding]:
    if not re.search(r"^\s*switchport mode access\b", text, re.IGNORECASE | re.MULTILINE):
        return []
    if not re.search(r"^\s*switchport port-security\b", text, re.IGNORECASE | re.MULTILINE):
        return [Finding(
            "PORT-SECURITY", "low",
            "Access ports without port-security",
            "switchport mode access present; no port-security found",
            "Consider 'switchport port-security' (max 1-2 MACs, sticky, violation restrict).",
        )]
    return []


def interface_block(text: str, name: str) -> str | None:
    """Return the config block for a given interface, or None if not found."""
    lines = text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if re.match(rf"^\s*interface\s+{re.escape(name)}\s*$", ln, re.IGNORECASE):
            start = i
            break
    if start is None:
        return None
    block = [lines[start]]
    for ln in lines[start + 1:]:
        if re.match(r"^\s*(interface\s+\S+|!|line\s+|router\s+|ip\s+route)", ln, re.IGNORECASE):
            break
        block.append(ln)
    return "\n".join(block)


def check_vlan1(text: str) -> list[Finding]:
    block = interface_block(text, "Vlan1")
    if block and re.search(r"^\s*ip address\b", block, re.IGNORECASE | re.MULTILINE) \
            and not re.search(r"^\s*shutdown\s*$", block, re.IGNORECASE | re.MULTILINE):
        return [Finding(
            "VLAN1-MGMT", "low",
            "Management on default VLAN 1 (Vlan1 SVI has an IP)",
            "interface Vlan1 with ip address",
            "Move management to a dedicated VLAN and shut down Vlan1 if unused.",
        )]
    return []


CHECKS = [
    check_telnet,
    check_enable_secret,
    check_plaintext_passwords,
    check_snmp,
    check_http_server,
    check_logging,
    check_ntp,
    check_vty_hardening,
    check_aaa,
    check_banner,
    check_discovery,
    check_switchports,
    check_vlan1,
]


def audit_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(text))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.check))
    return findings


def score_of(findings: list[Finding]) -> tuple[int, str]:
    score = max(0, 100 - sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def device_name(text: str, fallback: str) -> str:
    m = re.search(r"^\s*hostname\s+(\S+)", text, re.IGNORECASE | re.MULTILINE)
    return m.group(1) if m else fallback


def audit_file(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = audit_text(text)
    score, grade = score_of(findings)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("high", "medium", "low")}
    return {
        "file": str(path),
        "device": device_name(text, path.stem),
        "score": score,
        "grade": grade,
        "counts": counts,
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(reports: list[dict]) -> str:
    out: list[str] = ["# Network Audit Report", ""]
    for r in reports:
        c = r["counts"]
        out.append(f"## {r['device']}  ({Path(r['file']).name})")
        out.append("")
        out.append(f"**Score: {r['score']}/100 (Grade {r['grade']})** — "
                   f"{c['high']} high, {c['medium']} medium, {c['low']} low")
        out.append("")
        if not r["findings"]:
            out.append("No issues found by the current rule set.")
            out.append("")
            continue
        for sev, label in (("high", "High"), ("medium", "Medium"), ("low", "Low")):
            items = [f for f in r["findings"] if f["severity"] == sev]
            if not items:
                continue
            out.append(f"### {label}")
            out.append("")
            for f in items:
                out.append(f"- **{f['title']}**  `[{f['check']}]`")
                out.append(f"  - Evidence: `{f['evidence']}`")
                out.append(f"  - Fix: {f['recommendation']}")
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit Cisco IOS-style config files and produce a scored report.",
    )
    parser.add_argument("paths", nargs="+", help="Config files or directories containing .cfg files")
    parser.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of markdown")
    args = parser.parse_args(argv)

    files: list[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(p.glob("*.cfg")))
        elif p.is_file():
            files.append(p)
        else:
            print(f"warning: skipping missing path: {p}", file=sys.stderr)

    if not files:
        print("error: no config files found", file=sys.stderr)
        return 2

    reports = [audit_file(f) for f in files]
    text = json.dumps(reports, indent=2) if args.json else render_markdown(reports)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"report written to {args.output}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
