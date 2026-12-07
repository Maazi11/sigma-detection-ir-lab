# sigma-detection-ir-lab

[![CI](https://github.com/Maazi11/sigma-detection-ir-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Maazi11/sigma-detection-ir-lab/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Sigma](https://img.shields.io/badge/Sigma-10%20rules-purple)
![License](https://img.shields.io/badge/license-MIT-green)

A detection-engineering and incident-response lab: **10 Sigma rules** for a
ransomware-precursor attack chain, a small **offline Sigma evaluator** so the
rules can be unit-tested, a **labelled event dataset** that checks every rule for
false positives and false negatives in CI, **alert prioritisation** by severity
and asset criticality, **incident grouping**, and **NIST SP 800-61 incident
reports** with an **ATT&CK Navigator** layer.

![Incident timeline](screenshots/incident-timeline.png)

## Why this project
SOC teams increasingly treat detections as code: rules are written in a
vendor-neutral format (Sigma), reviewed, and **tested before deployment** so a
"small tuning change" doesn't silently break detection or flood the queue.
After detection come the other half of the job, triage and response: deciding
which alerts matter, linking them into one incident and writing it up. This lab
covers that whole loop on data anyone can reproduce.

## The detections
| Rule | Technique | Level | Logic highlights |
|---|---|---|---|
| Office application spawns shell / script host | T1566.001, T1204.002 | high | `all of selection_*` (parent + child) |
| PowerShell encoded command | T1059.001, T1027 | medium | encoded-flag variants |
| Certutil used to download a file | T1105 | high | `urlcache`/`verifyctl`; `-hashfile` stays quiet |
| Account and privileged group discovery | T1033, T1087.002 | low | `1 of selection_*`; plain `whoami` / `net use` stay quiet |
| Scheduled task created from command line | T1053.005 | medium | `selection and not filter_updaters` |
| Suspicious access to LSASS memory | T1003.001 | high | Sysmon 10, GrantedAccess list, AV filtered |
| LSASS dump via comsvcs.dll MiniDump | T1003.001, T1218.011 | critical | `contains|all` |
| Defender protection disabled via PowerShell | T1562.001 | high | `all of selection_*`; `Get-MpPreference` stays quiet |
| Volume shadow copies deleted | T1490 | critical | vssadmin / wmic |
| Event log cleared with wevtutil | T1070.001 | high | `re` modifier; `wevtutil qe` stays quiet |

Rules follow the [Sigma specification](https://sigmahq.io/docs/basics/rules.html)
(UUIDs, ATT&CK tags, logsource, false positives) and are linted in CI.

## Architecture
```mermaid
flowchart LR
    R[rules/*.yml<br/>Sigma] --> C[sigma.py<br/>compile: modifiers, wildcards,<br/>condition parser]
    D[data/events.jsonl<br/>labelled Sysmon events] --> N[engine.py<br/>normalise to Sigma logsource]
    C --> M{match}
    N --> M
    M --> V[validate<br/>TP / FP / FN per rule]
    M --> A[alerts]
    AS[config/assets.yaml] --> T[triage.py<br/>priority · incident grouping · kill chain]
    A --> T --> RP[report.py<br/>NIST 800-61 report · HTML · JSON<br/>ATT&CK Navigator layer]
```

## Quick start
```bash
git clone https://github.com/Maazi11/sigma-detection-ir-lab.git
cd sigma-detection-ir-lab
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

python -m sigmalab lint                         # rule hygiene
python -m sigmalab validate                     # rules vs labels, exit 1 on any FP/FN
python -m sigmalab investigate --out reports/   # alerts → incidents → reports
```
Open `reports/report.html`. Load `reports/attack-navigator-layer.json` in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) ("Open Existing Layer" → "Upload from local").

## Results on the sample dataset
`data/events.jsonl` contains 24 **synthetic** Sysmon events written from
documented attacker tradecraft ([`scripts/generate_events.py`](scripts/generate_events.py)):
an 11-event intrusion on finance workstation `WS-FIN-07` (malicious macro →
encoded PowerShell → certutil download → discovery → scheduled task → LSASS dump →
Defender disabled → shadow copies deleted → logs cleared) and 13 benign events
that **look like** the attack (hash checks, updater tasks, AV scanning LSASS, log
queries, an SCCM script).

```
24 events, 10 rules -> 13 alerts -> 2 incidents (validation PASS: TP 13, FP 0, FN 0)
  [P1] 100  INC-20261203-001  WS-FIN-07.corp.local     12 alerts  initial-access -> execution -> persistence -> defense-evasion -> credential-access -> discovery -> command-and-control -> impact
  [P3]  41  INC-20261203-002  SRV-UPD-01.corp.local     1 alerts  execution -> defense-evasion
```

- **Triage works as intended:** the 12-alert intrusion on a high-criticality
  finance PC is P1. The single SCCM encoded-PowerShell alert is a *benign true
  positive* (the rule is right, the activity is harmless) and lands at P3. The
  report decodes it to `Get-HotFix`, which lets an analyst close it in seconds.
- **The report extracts IOCs** from command lines (download URL, dropped DLL,
  dump file, persistence task name) and **decodes the attacker's PowerShell**
  (`$c=New-Object Net.WebClient`).
- Full output, including both incident reports, is in [`examples/sample-report/`](examples/sample-report/).

> **Honest caveat:** the dataset was written together with the rules, so 100%
> precision/recall here proves the logic and filters behave as designed. It is
> **not** a real-world detection rate. The value is regression testing: if a rule
> or filter is changed and breaks, CI fails.

| Incident queue | Validation |
|---|---|
| ![Queue](screenshots/incident-queue.png) | ![Validation](screenshots/validation.png) |

## Prioritisation model
`priority = level points (low 15 · medium 30 · high 45 · critical 60) × asset criticality (low 1.0 · medium 1.2 · high 1.5 · critical 2.0)`,
capped at 100. Alerts on the same host less than 60 minutes apart form one incident.
Incident score = highest alert priority + 5 per additional ATT&CK tactic.
Severity: P1 ≥ 80, P2 ≥ 60, P3 ≥ 30, else P4. Simple on purpose, so every number
in the queue can be explained.

## Using the rules elsewhere
The YAML files are standard Sigma and can be converted with
[pySigma / sigma-cli](https://github.com/SigmaHQ/sigma-cli) to Splunk SPL,
Microsoft Sentinel KQL, Elastic or Wazuh queries, e.g.
`sigma convert -t splunk -p sysmon rules/`. That conversion is **not yet tested
in this repo** (planned, see roadmap).

## Testing
```bash
pytest -v
```
49 tests: field modifiers, wildcards, `null`, keyword search, condition
precedence (`not` > `and` > `or`, parentheses, `1 of`/`all of`/`them`), error
handling for unsupported or broken rules, linting, the full validation (0 FP / 0 FN),
a deliberately missed variant (`wbadmin delete catalog`) to prove false negatives
are reported, triage maths, incident grouping, report contents, Navigator format,
PowerShell decoding, CLI exit codes and HTML escaping.

## Skills demonstrated
Detection engineering · Sigma · Sysmon and Windows process telemetry · MITRE ATT&CK
mapping · false-positive tuning with filters · detection testing (TP/FP/FN,
precision/recall) · alert triage and prioritisation · incident response (NIST SP
800-61) · writing a recursive-descent parser · Python testing and CI.

## Limitations
- The evaluator supports a subset of Sigma (no `cidr`, `base64offset`, `windash`, aggregations or correlations); unsupported features raise errors instead of silently passing.
- Events are synthetic and limited to Sysmon EID 1 and 10.
- Asset criticality comes from a static YAML file, not a CMDB.
- Incident grouping is per host; cross-host lateral movement is not linked yet.

## Roadmap
- [ ] CI step converting the rules with `sigma-cli` to SPL and KQL
- [ ] Replay real lab telemetry (Sysmon + Atomic Red Team) from a Wazuh lab once virtualization is available
- [ ] Cross-host correlation (same user / hash on several hosts)
- [ ] Rules for lateral movement (PsExec, WMI) and Kerberoasting (4769)

## References
- Sigma rule specification: https://github.com/SigmaHQ/sigma-specification · SigmaHQ rules (inspiration; no rules copied): https://github.com/SigmaHQ/sigma
- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide*
- MITRE ATT&CK: https://attack.mitre.org/ · LOLBAS project: https://lolbas-project.github.io/
- Atomic Red Team (for future real-telemetry tests): https://github.com/redcanaryco/atomic-red-team

Parts of this project were developed with AI assistance.

## License
MIT
