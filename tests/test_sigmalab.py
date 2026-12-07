import json
from pathlib import Path

import pytest
import yaml

from sigmalab import cli, engine, report, triage
from sigmalab.lint import lint_rules
from sigmalab.sigma import SigmaError, compile_rule, load_rules

ROOT = Path(__file__).resolve().parents[1]
RULES = load_rules(ROOT / "rules")
EVENTS = engine.load_events(ROOT / "data" / "events.jsonl")
ASSETS = triage.load_assets(ROOT / "config" / "assets.yaml")


def rule(detection, logsource=None, level="medium", tags=("attack.execution", "attack.t1059.001")):
    return compile_rule({"title": "t", "id": "x", "level": level, "tags": list(tags),
                         "logsource": logsource or {"product": "windows"}, "detection": detection})


EV = {"product": "windows", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami /all", "ParentImage": "C:\\x\\WINWORD.EXE"}


# ----------------------------------------------------------------------- evaluator
@pytest.mark.parametrize("detection,expected", [
    ({"s": {"Image|endswith": "\\cmd.exe"}, "condition": "s"}, True),
    ({"s": {"Image|endswith": "\\CMD.EXE"}, "condition": "s"}, True),                  # case-insensitive
    ({"s": {"Image|startswith": "C:\\Windows"}, "condition": "s"}, True),
    ({"s": {"CommandLine|contains": ["foo", "whoami"]}, "condition": "s"}, True),        # list = OR
    ({"s": {"CommandLine|contains|all": ["whoami", "/all"]}, "condition": "s"}, True),
    ({"s": {"CommandLine|contains|all": ["whoami", "/priv"]}, "condition": "s"}, False),
    ({"s": {"CommandLine": "cmd /c who*"}, "condition": "s"}, True),                    # wildcard
    ({"s": {"CommandLine": "cmd /c who?mi /all"}, "condition": "s"}, True),
    ({"s": {"CommandLine|re": r"whoami\s+/(all|priv)"}, "condition": "s"}, True),
    ({"s": {"User": None}, "condition": "s"}, True),                                    # null = field absent
    ({"s": {"Image|endswith": "\\cmd.exe", "ParentImage|endswith": "\\explorer.exe"}, "condition": "s"}, False),  # map = AND
    ({"s": [{"Image": "nope"}, {"ParentImage|endswith": "WINWORD.EXE"}], "condition": "s"}, True),              # list of maps = OR
    ({"s": ["whoami"], "condition": "s"}, True),                                        # keyword search
])
def test_field_matching(detection, expected):
    assert rule(detection).matches(EV) is expected


@pytest.mark.parametrize("condition,expected", [
    ("a and b", False), ("a or b", True), ("a and not b", True), ("not a", False),
    ("a or b and c", True),             # and binds tighter than or
    ("(a or b) and c", False),
    ("1 of sel_*", True), ("all of sel_*", False), ("1 of them", True), ("all of them", False),
    ("not (b or c)", True),
])
def test_condition_logic(condition, expected):
    import fnmatch
    import re
    searches = {"a": {"Image|endswith": "cmd.exe"}, "b": {"Image|endswith": "powershell.exe"}, "c": {"User": "admin"},
                "sel_1": {"CommandLine|contains": "whoami"}, "sel_2": {"CommandLine|contains": "nltest"}}
    words = re.findall(r"[a-z_*0-9]+", condition)
    if "them" in words:
        keep = searches
    else:
        keep = {n: d for n, d in searches.items() if any(fnmatch.fnmatchcase(n, w) for w in words)}
    assert rule({**keep, "condition": condition}).matches(EV) is expected


@pytest.mark.parametrize("detection,message", [
    ({"s": {"Image|base64": "x"}, "condition": "s"}, "unsupported modifier"),
    ({"s": {"Image": "x"}, "condition": "t"}, "undefined search"),
    ({"s": {"Image": "x"}, "t": {"Image": "y"}, "condition": "s"}, "not used"),
    ({"s": {"Image": "x"}, "condition": "(s"}, "missing"),
    ({"s": {"Image": "x"}, "condition": "s s"}, "unexpected token"),
    ({"s": {"Image": "x"}, "condition": "1 of nope*"}, "matches no search"),
    ({"s": {"Image": "x"}}, "no condition"),
])
def test_invalid_rules_raise(detection, message):
    with pytest.raises(SigmaError, match=message):
        rule(detection)


def test_logsource_must_match():
    r = rule({"s": {"Image|endswith": "cmd.exe"}, "condition": "s"}, logsource={"product": "windows", "category": "process_access"})
    assert not r.matches({**EV, "category": "process_creation"})
    assert r.matches({**EV, "category": "process_access"})


def test_tags_split_into_techniques_and_tactics():
    r = rule({"s": {"Image": "x"}, "condition": "s"}, tags=("attack.credential-access", "attack.t1003.001"))
    assert r.techniques == ["T1003.001"] and r.tactics == ["credential-access"]


# ----------------------------------------------------------------------- repository rules and data
def test_all_rules_compile_and_lint_clean():
    assert len(RULES) == 10
    assert lint_rules(ROOT / "rules") == []


def test_lint_catches_problems(tmp_path):
    (tmp_path / "Bad Rule.yml").write_text(yaml.safe_dump({"title": "x", "id": "not-a-uuid", "status": "draft", "tags": ["attack.Execution"],
                                                           "logsource": {}, "detection": {"s": {"a": 1}, "condition": "s"}, "level": "high"}))
    problems = " ".join(lint_rules(tmp_path))
    for expected in ("snake_case", "not a UUID", "status", "malformed ATT&CK tag", "no ATT&CK technique", "missing 'author'"):
        assert expected in problems


def test_events_are_normalised_to_sigma_categories():
    cats = {e["category"] for e in EVENTS}
    assert cats == {"process_creation", "process_access"}


def test_validation_has_no_false_positives_or_negatives():
    result = engine.validate(RULES, EVENTS)
    assert result["passed"], json.dumps(result["rules"], indent=1)
    assert result["totals"] == {"tp": 13, "fp": 0, "fn": 0}


def test_filters_suppress_benign_lookalikes():
    alerts = engine.run(RULES, EVENTS)
    hits = {(a.event.get("_note"), engine.rule_name(a.rule)) for a in alerts}
    for note in ("updater, filtered", "antivirus scan, filtered", "hash check, not a download", "query, not clear", "drive mapping"):
        assert not any(n == note for n, _ in hits)


def test_validation_reports_a_false_negative(tmp_path):
    events = EVENTS + [{"product": "windows", "category": "process_creation", "Image": "C:\\Windows\\System32\\wbadmin.exe",
                        "CommandLine": "wbadmin delete catalog -quiet", "_expected": ["proc_creation_win_shadow_copy_deletion"]}]
    result = engine.validate(RULES, events)
    assert not result["passed"] and result["rules"]["proc_creation_win_shadow_copy_deletion"]["fn"] == 1


# ----------------------------------------------------------------------- triage
def test_priority_uses_level_and_asset_criticality():
    alerts = engine.run(RULES, EVENTS)
    by = {(engine.rule_name(a.rule), a.host.split(".")[0]): triage.priority(a, ASSETS) for a in alerts}
    assert by[("proc_creation_win_shadow_copy_deletion", "WS-FIN-07")] == 90        # critical 60 x high 1.5
    assert by[("proc_creation_win_powershell_encoded", "SRV-UPD-01")] == 36         # medium 30 x medium 1.2
    assert triage.priority(alerts[0], {}) <= 60                                      # unknown asset => low multiplier


def test_incident_grouping_and_severity():
    incidents = triage.group_incidents(engine.run(RULES, EVENTS), ASSETS)
    assert [(i.host.split(".")[0], i.severity, len(i.alerts)) for i in incidents] == [("WS-FIN-07", "P1", 12), ("SRV-UPD-01", "P3", 1)]
    main = incidents[0]
    assert main.tactics[0] == "initial-access" and main.tactics[-1] == "impact"
    assert main.users == ["CORP\\a.weber"]


def test_time_gap_splits_incidents():
    alerts = [a for a in engine.run(RULES, EVENTS) if a.host.startswith("WS-FIN")]
    assert len(triage.group_incidents(alerts, ASSETS, gap_minutes=5)) > 1


# ----------------------------------------------------------------------- reports
def test_incident_report_contents():
    inc = triage.group_incidents(engine.run(RULES, EVENTS), ASSETS)[0]
    md = report.incident_markdown(inc)
    for text in ("Severity P1", "## 2. Containment", "Isolate **WS-FIN-07.corp.local**", "T1490", "http://198.51.100.200/p.dat",
                 "OneDrive Sync Helper", "Restore from offline/immutable backups"):
        assert text in md
    assert report.extract_iocs(inc)["task"] == ["OneDrive Sync Helper"]


def test_navigator_layer_format():
    layer = report.navigator_layer(engine.run(RULES, EVENTS))
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1003.001"] == 2 and scores["T1490"] == 1


def test_html_escapes_event_content():
    events = [{"product": "windows", "category": "process_creation", "Computer": "<b>h</b>", "UtcTime": "2026-12-03T09:00:00.000Z",
               "Image": "C:\\Windows\\System32\\wevtutil.exe", "CommandLine": "wevtutil.exe cl <script>alert(1)</script> x"}]
    alerts = engine.run(RULES, events)
    html = report.html(triage.group_incidents(alerts, {}), engine.validate(RULES, events), alerts)
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html


# ----------------------------------------------------------------------- cli
def test_cli_investigate(tmp_path, capsys):
    assert cli.main(["investigate", "--out", str(tmp_path)]) == 0
    names = {p.name for p in tmp_path.iterdir()}
    assert {"report.html", "validation.md", "alerts.json", "incidents.json", "attack-navigator-layer.json"} <= names
    assert any(n.startswith("INC-") for n in names)
    assert "13 alerts -> 2 incidents" in capsys.readouterr().out


def test_cli_validate_and_lint_exit_codes(tmp_path):
    assert cli.main(["validate"]) == 0
    assert cli.main(["lint"]) == 0
    bad = tmp_path / "events.jsonl"
    bad.write_text('{"Image": "x"}\n{broken\n')
    assert cli.main(["validate", "--events", str(bad)]) == 1


def test_decode_encoded_powershell():
    assert report.decode_powershell("powershell -nop -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA") == "$c=New-Object Net.WebClient"
    assert report.decode_powershell("powershell -File x.ps1") is None
    inc = triage.group_incidents(engine.run(RULES, EVENTS), ASSETS)[0]
    assert "$c=New-Object Net.WebClient" in report.extract_iocs(inc)["decoded_powershell"]


def test_cli_survives_legacy_windows_console(tmp_path, monkeypatch):
    import io
    import sys
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    assert cli.main(["investigate", "--out", str(tmp_path)]) == 0
