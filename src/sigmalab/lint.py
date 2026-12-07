"""Style and metadata checks on top of what compile_rule already enforces."""
from __future__ import annotations

import re
import uuid
from pathlib import Path

import yaml

REQUIRED = ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "falsepositives", "level")
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
TAG = re.compile(r"attack\.(t\d{4}(\.\d{3})?|[a-z]+(-[a-z]+)*)$")
NAME = re.compile(r"^[a-z0-9_]+\.yml$")


def lint_rules(directory: Path) -> list[str]:
    problems: list[str] = []
    for path in sorted(directory.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        where = path.name
        if not NAME.match(path.name):
            problems.append(f"{where}: file name should be lowercase snake_case .yml")
        for key in REQUIRED:
            if key not in data:
                problems.append(f"{where}: missing '{key}'")
        try:
            uuid.UUID(str(data.get("id")))
        except ValueError:
            problems.append(f"{where}: id is not a UUID")
        if data.get("status") not in STATUSES:
            problems.append(f"{where}: status must be one of {sorted(STATUSES)}")
        tags = data.get("tags", [])
        for tag in tags:
            if tag.startswith("attack.") and not TAG.match(tag):
                problems.append(f"{where}: malformed ATT&CK tag '{tag}'")
        if not any(re.match(r"attack\.t\d{4}", t) for t in tags):
            problems.append(f"{where}: no ATT&CK technique tag")
        if len(str(data.get("title", ""))) > 110:
            problems.append(f"{where}: title longer than 110 characters")
    return problems
