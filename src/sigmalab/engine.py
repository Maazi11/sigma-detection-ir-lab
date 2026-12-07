"""Load events, normalise them to Sigma log sources, run rules, validate against labels."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .sigma import Event, Rule

# (channel, event id) -> Sigma logsource category
CATEGORY_MAP = {
    ("Microsoft-Windows-Sysmon/Operational", 1): "process_creation",
    ("Microsoft-Windows-Sysmon/Operational", 3): "network_connection",
    ("Microsoft-Windows-Sysmon/Operational", 10): "process_access",
    ("Microsoft-Windows-Sysmon/Operational", 11): "file_event",
    ("Microsoft-Windows-Sysmon/Operational", 13): "registry_set",
}


def normalise(event: Event) -> Event:
    e = dict(event)
    e.setdefault("product", "windows")
    category = CATEGORY_MAP.get((e.get("Channel"), int(e.get("EventID", 0))))
    if category:
        e.setdefault("category", category)
    return e


def load_events(path: str | Path) -> list[Event]:
    events = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if line.strip():
                try:
                    events.append(normalise(json.loads(line)))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{n}: invalid JSON ({exc.msg})") from exc
    return events


@dataclass
class Alert:
    rule: Rule
    event: Event

    @property
    def time(self) -> str:
        return self.event.get("UtcTime", "")

    @property
    def host(self) -> str:
        return self.event.get("Computer", "unknown")

    def to_dict(self) -> dict[str, Any]:
        return {"time": self.time, "host": self.host, "rule": self.rule.title, "rule_file": rule_name(self.rule),
                "level": self.rule.level, "techniques": self.rule.techniques, "tactics": self.rule.tactics,
                "user": self.event.get("User"), "image": self.event.get("Image") or self.event.get("SourceImage"),
                "command_line": self.event.get("CommandLine"), "target": self.event.get("TargetImage")}


def rule_name(rule: Rule) -> str:
    return Path(rule.path).stem


def run(rules: list[Rule], events: list[Event]) -> list[Alert]:
    alerts = [Alert(r, e) for e in events for r in rules if r.matches(e)]
    return sorted(alerts, key=lambda a: a.time)


def validate(rules: list[Rule], events: list[Event]) -> dict[str, Any]:
    """Compare rule hits with the ``_expected`` labels on each event."""
    per_rule = {rule_name(r): {"title": r.title, "tp": 0, "fp": 0, "fn": 0, "fp_events": [], "fn_events": []} for r in rules}
    for i, event in enumerate(events):
        expected = set(event.get("_expected", []))
        for r in rules:
            name, hit = rule_name(r), r.matches(event)
            stats = per_rule[name]
            if hit and name in expected:
                stats["tp"] += 1
            elif hit:
                stats["fp"] += 1
                stats["fp_events"].append(i)
            elif name in expected:
                stats["fn"] += 1
                stats["fn_events"].append(i)
    for stats in per_rule.values():
        tp, fp, fn = stats["tp"], stats["fp"], stats["fn"]
        stats["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
        stats["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
    totals = {k: sum(s[k] for s in per_rule.values()) for k in ("tp", "fp", "fn")}
    return {"rules": per_rule, "totals": totals, "events": len(events),
            "passed": totals["fp"] == 0 and totals["fn"] == 0}
