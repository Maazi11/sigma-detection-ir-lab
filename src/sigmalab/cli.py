"""sigmalab command line.

    python -m sigmalab lint                 # check rule files
    python -m sigmalab validate             # rules vs labelled events (exit 1 on any FP/FN)
    python -m sigmalab investigate --out reports/
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, engine, report, triage
from .sigma import SigmaError, load_rules

ROOT = Path(__file__).resolve().parents[2]


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--rules", default=str(ROOT / "rules"))
    p.add_argument("--events", default=str(ROOT / "data" / "events.jsonl"))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="sigmalab", description="Sigma detection testing, alert triage and incident reports.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lint = sub.add_parser("lint", help="validate rule files")
    lint.add_argument("--rules", default=str(ROOT / "rules"))
    val = sub.add_parser("validate", help="test rules against labelled events")
    _common(val)
    inv = sub.add_parser("investigate", help="run rules, triage alerts, write IR reports")
    _common(inv)
    inv.add_argument("--assets", default=str(ROOT / "config" / "assets.yaml"))
    inv.add_argument("--out", default="reports")
    args = ap.parse_args(argv)

    try:
        rules = load_rules(args.rules)
    except (SigmaError, OSError) as exc:
        print(f"rule error: {exc}", file=sys.stderr)
        return 1

    if args.cmd == "lint":
        from .lint import lint_rules
        problems = lint_rules(Path(args.rules))
        for p in problems:
            print(f"  {p}")
        print(f"{len(rules)} rules compiled, {len(problems)} lint problem(s)")
        return 1 if problems else 0

    try:
        events = engine.load_events(args.events)
    except (OSError, ValueError) as exc:
        print(f"event error: {exc}", file=sys.stderr)
        return 1
    result = engine.validate(rules, events)

    if args.cmd == "validate":
        print(report.validation_markdown(result))
        return 0 if result["passed"] else 1

    alerts = engine.run(rules, events)
    incidents = triage.group_incidents(alerts, triage.load_assets(args.assets))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for inc in incidents:
        (out / f"{inc.id}.md").write_text(report.incident_markdown(inc), encoding="utf-8")
    (out / "validation.md").write_text(report.validation_markdown(result), encoding="utf-8")
    (out / "alerts.json").write_text(report.dumps([a.to_dict() for a in alerts]), encoding="utf-8")
    (out / "incidents.json").write_text(report.dumps([i.to_dict() for i in incidents]), encoding="utf-8")
    (out / "attack-navigator-layer.json").write_text(report.dumps(report.navigator_layer(alerts)), encoding="utf-8")
    (out / "report.html").write_text(report.html(incidents, result, alerts), encoding="utf-8")

    print(f"{len(events)} events, {len(rules)} rules -> {len(alerts)} alerts -> {len(incidents)} incidents "
          f"(validation {'PASS' if result['passed'] else 'FAIL'}: TP {result['totals']['tp']}, FP {result['totals']['fp']}, FN {result['totals']['fn']})")
    for inc in incidents:
        print(f"  [{inc.severity}] {inc.score:3}  {inc.id}  {inc.host:24} {len(inc.alerts):2} alerts  {' -> '.join(inc.tactics)}")
    print(f"Reports written to {out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
