"""Incident-response reports (NIST SP 800-61 structure), validation report and ATT&CK Navigator layer."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .engine import Alert
from .triage import Incident

TECHNIQUE_NAMES = {
    "T1566.001": "Phishing: Spearphishing Attachment", "T1204.002": "User Execution: Malicious File",
    "T1059.001": "Command and Scripting Interpreter: PowerShell", "T1027": "Obfuscated Files or Information",
    "T1105": "Ingress Tool Transfer", "T1033": "System Owner/User Discovery", "T1087.002": "Account Discovery: Domain Account",
    "T1053.005": "Scheduled Task/Job: Scheduled Task", "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1218.011": "System Binary Proxy Execution: Rundll32", "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1490": "Inhibit System Recovery", "T1070.001": "Indicator Removal: Clear Windows Event Logs",
}

# What to do per technique, by NIST 800-61 phase.
PLAYBOOK = {
    "T1566.001": ("Quarantine the delivering email in all mailboxes; block sender and attachment hash.", "Remove the document from the endpoint and mail store."),
    "T1059.001": ("Decode the encoded command (base64, UTF-16LE) and extract IOCs.", "Enable PowerShell Script Block Logging and Constrained Language Mode where possible."),
    "T1105": ("Block the download URL/IP at proxy and firewall; collect the downloaded file for analysis.", "Delete the dropped payload; hunt for the same hash fleet-wide."),
    "T1053.005": ("Record the task name and action as an IOC.", "Delete the scheduled task (schtasks /delete /tn <name> /f) and its payload."),
    "T1003.001": ("Assume all credentials used on the host are compromised.", "Reset passwords of every account that logged on to the host; reset KRBTGT twice if a domain admin was exposed; enable LSA protection / Credential Guard."),
    "T1562.001": ("Check Defender status and exclusions on the host.", "Re-enable real-time protection, remove malicious exclusions, enable Tamper Protection."),
    "T1490": ("Treat as imminent ransomware: isolate immediately.", "Restore from offline/immutable backups; shadow copies are gone."),
    "T1070.001": ("Pull forwarded logs from the SIEM; local logs were cleared.", "Make sure logs are forwarded in near real time; alert on 1102/104."),
    "T1087.002": ("Note which groups/users were enumerated.", "Review privileged group membership for unexpected changes."),
}

_IOC_PATTERNS = [("url", re.compile(r"https?://[^\s\"']+")), ("file", re.compile(r"[A-Za-z]:\\[^\s\"',]+\.(?:dll|exe|dmp|ps1|dat)", re.I)),
                 ("task", re.compile(r'/tn\s+"([^"]+)"', re.I))]


_ENC = re.compile(r"\s-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})", re.I)


def decode_powershell(cmd: str) -> str | None:
    """Decode a PowerShell -EncodedCommand argument (base64 of UTF-16LE). Text only; never executed."""
    m = _ENC.search(cmd or "")
    if not m:
        return None
    import base64
    import binascii
    try:
        return base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le", errors="replace")
    except (binascii.Error, ValueError):
        return None


def extract_iocs(incident: Incident) -> dict[str, list[str]]:
    found: dict[str, set[str]] = {k: set() for k, _ in _IOC_PATTERNS}
    for a in incident.alerts:
        cmd = a.event.get("CommandLine") or ""
        for kind, rx in _IOC_PATTERNS:
            for m in rx.finditer(cmd):
                value = m.group(1) if m.groups() else m.group(0)
                if not value.lower().startswith("c:\\windows\\"):
                    found[kind].add(value)
        decoded = decode_powershell(cmd)
        if decoded:
            found.setdefault("decoded_powershell", set()).add(decoded)
    return {k: sorted(v) for k, v in found.items() if v}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def incident_markdown(inc: Incident) -> str:
    d = inc.to_dict()
    iocs = extract_iocs(inc)
    lines = [f"# Incident report {inc.id}: {inc.host}", "",
             f"**Severity {inc.severity}** (score {inc.score}/100) · asset criticality **{inc.asset.get('criticality', 'low')}** "
             f"({inc.asset.get('role', 'unknown role')}) · users: {', '.join(inc.users) or '-'}",
             f"Window: {inc.start} → {inc.end} · {len(inc.alerts)} alerts · tactics: {' → '.join(inc.tactics)}", "",
             "## 1. Detection and analysis", "",
             "| Time (UTC) | Priority | Level | Rule | ATT&CK | Evidence |", "|---|---|---|---|---|---|"]
    for a in d["alerts"]:
        evidence = (a["command_line"] or f"{a['image']} → {a['target']}").replace("|", "/")
        lines.append(f"| {a['time'][11:19]} | {a['priority']} | {a['level']} | {a['rule']} | {', '.join(a['techniques'])} | `{evidence[:140]}` |")
    lines += ["", "### Attack chain (ATT&CK)", ""]
    for t in inc.techniques:
        lines.append(f"- **{t}** {TECHNIQUE_NAMES.get(t, '')}")
    if iocs:
        lines += ["", "### Indicators from command lines", ""] + [f"- {k}: " + ", ".join(f"`{v}`" for v in vals) for k, vals in iocs.items()]
    contain = [PLAYBOOK[t][0] for t in inc.techniques if t in PLAYBOOK]
    eradicate = [PLAYBOOK[t][1] for t in inc.techniques if t in PLAYBOOK]
    lines += ["", "## 2. Containment", ""]
    if inc.severity in ("P1", "P2"):
        lines.append(f"- Isolate **{inc.host}** from the network (EDR network containment) and preserve memory/disk if possible.")
        if inc.users:
            lines.append(f"- Disable and reset: {', '.join(inc.users)}; revoke active sessions and tokens.")
    lines += [f"- {c}" for c in dict.fromkeys(contain)]
    lines += ["", "## 3. Eradication and recovery", ""] + [f"- {e}" for e in dict.fromkeys(eradicate)]
    if not eradicate:
        lines.append("- Confirm the activity was authorised; document and close if so.")
    lines += ["", "## 4. Lessons learned (to complete after the incident)", "",
              "- Which control should have stopped this earlier (mail filtering, macro policy, ASR rules)?",
              "- Were the alerts triaged within the SLA for their severity?",
              "- Which detections were missing or noisy? Add them to the rule backlog.", "",
              f"_Generated {_now()} by sigma-detection-ir-lab v{__version__} from synthetic events._"]
    return "\n".join(lines) + "\n"


def validation_markdown(result: dict[str, Any]) -> str:
    lines = ["# Detection validation", "", f"{result['events']} labelled events · TP {result['totals']['tp']} · FP {result['totals']['fp']} · "
             f"FN {result['totals']['fn']} · **{'PASS' if result['passed'] else 'FAIL'}**", "",
             "| Rule | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    for name, s in sorted(result["rules"].items()):
        lines.append(f"| {s['title']} | {s['tp']} | {s['fp']} | {s['fn']} | {s['precision'] if s['precision'] is not None else '-'} | {s['recall'] if s['recall'] is not None else '-'} |")
    return "\n".join(lines) + "\n"


def navigator_layer(alerts: list[Alert], name: str = "sigma-detection-ir-lab") -> dict[str, Any]:
    """ATT&CK Navigator layer (format 4.5): score = number of alerts per technique."""
    counts: dict[str, list[str]] = {}
    for a in alerts:
        for t in a.rule.techniques:
            counts.setdefault(t, []).append(a.rule.title)
    return {
        "name": name, "domain": "enterprise-attack", "versions": {"attack": "17", "navigator": "5.1.0", "layer": "4.5"},
        "description": "Techniques detected in the synthetic incident dataset",
        "techniques": [{"techniqueID": t, "score": len(v), "comment": "; ".join(sorted(set(v))), "enabled": True}
                       for t, v in sorted(counts.items())],
        "gradient": {"colors": ["#fff3b0", "#e85d04", "#9d0208"], "minValue": 0, "maxValue": max((len(v) for v in counts.values()), default=1)},
        "legendItems": [], "showTacticRowBackground": True,
    }


def html(incidents: list[Incident], validation: dict[str, Any], alerts: list[Alert]) -> str:
    env = Environment(loader=PackageLoader("sigmalab", "templates"), autoescape=select_autoescape(["html", "j2"]))
    return env.get_template("report.html.j2").render(
        incidents=[(i.to_dict(), extract_iocs(i)) for i in incidents], validation=validation, total_alerts=len(alerts),
        names=TECHNIQUE_NAMES, version=__version__, generated=_now(), playbook=PLAYBOOK)


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, default=str)
