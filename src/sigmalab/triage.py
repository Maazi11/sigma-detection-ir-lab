"""Alert prioritisation and incident grouping.

priority(alert)   = level points x asset criticality multiplier (cap 100)
incident score    = highest alert priority + 5 per additional ATT&CK tactic (cap 100)
incident severity = P1 >= 80, P2 >= 60, P3 >= 30, else P4
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .engine import Alert

LEVEL_POINTS = {"informational": 0, "low": 15, "medium": 30, "high": 45, "critical": 60}
CRITICALITY = {"low": 1.0, "medium": 1.2, "high": 1.5, "critical": 2.0}
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
                "defense-evasion", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
                "exfiltration", "impact"]


def _ts(alert: Alert) -> datetime:
    return datetime.fromisoformat(alert.time.replace("Z", "+00:00"))


def load_assets(path: str | Path | None) -> dict[str, dict[str, Any]]:
    if not path or not Path(path).exists():
        return {}
    return {k.lower(): v for k, v in (yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}).get("assets", {}).items()}


def asset_info(host: str, assets: dict[str, dict[str, Any]]) -> dict[str, Any]:
    short = host.lower().split(".")[0]
    return assets.get(short) or assets.get(host.lower()) or {"criticality": "low", "role": "unknown"}


def priority(alert: Alert, assets: dict[str, dict[str, Any]]) -> int:
    crit = asset_info(alert.host, assets).get("criticality", "low")
    return min(100, round(LEVEL_POINTS[alert.rule.level] * CRITICALITY.get(crit, 1.0)))


@dataclass
class Incident:
    id: str
    host: str
    alerts: list[Alert] = field(default_factory=list)
    asset: dict[str, Any] = field(default_factory=dict)
    priorities: list[int] = field(default_factory=list)

    @property
    def tactics(self) -> list[str]:
        found = {t for a in self.alerts for t in a.rule.tactics}
        return [t for t in TACTIC_ORDER if t in found]

    @property
    def techniques(self) -> list[str]:
        return sorted({t for a in self.alerts for t in a.rule.techniques})

    @property
    def users(self) -> list[str]:
        return sorted({a.event.get("User") for a in self.alerts if a.event.get("User")})

    @property
    def score(self) -> int:
        return min(100, max(self.priorities) + 5 * max(0, len(self.tactics) - 1))

    @property
    def severity(self) -> str:
        s = self.score
        return "P1" if s >= 80 else "P2" if s >= 60 else "P3" if s >= 30 else "P4"

    @property
    def start(self) -> str:
        return self.alerts[0].time

    @property
    def end(self) -> str:
        return self.alerts[-1].time

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "host": self.host, "severity": self.severity, "score": self.score, "asset": self.asset,
                "start": self.start, "end": self.end, "users": self.users, "tactics": self.tactics,
                "techniques": self.techniques,
                "alerts": [{**a.to_dict(), "priority": p} for a, p in zip(self.alerts, self.priorities)]}


def group_incidents(alerts: list[Alert], assets: dict[str, dict[str, Any]], gap_minutes: int = 60) -> list[Incident]:
    """Alerts on the same host with less than ``gap_minutes`` between them form one incident."""
    incidents: list[Incident] = []
    open_by_host: dict[str, Incident] = {}
    for alert in sorted(alerts, key=_ts):
        inc = open_by_host.get(alert.host)
        if inc is None or _ts(alert) - _ts(inc.alerts[-1]) > timedelta(minutes=gap_minutes):
            inc = Incident(f"INC-{_ts(alert):%Y%m%d}-{len(incidents) + 1:03d}", alert.host, asset=asset_info(alert.host, assets))
            incidents.append(inc)
            open_by_host[alert.host] = inc
        inc.alerts.append(alert)
        inc.priorities.append(priority(alert, assets))
    return sorted(incidents, key=lambda i: -i.score)
