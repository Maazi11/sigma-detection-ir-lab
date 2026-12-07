"""A small, readable evaluator for a subset of the Sigma rule format.

Supported (enough for the rules in this repo and most process-based rules):

* detection items as maps (AND of fields) or lists of maps (OR)
* value lists (OR), ``null``, wildcards ``*`` and ``?`` (case-insensitive)
* modifiers ``contains``, ``startswith``, ``endswith``, ``all``, ``re``
* conditions with ``and``, ``or``, ``not``, parentheses, ``1 of x*``,
  ``all of x*``, ``1 of them``, ``all of them``

It is *not* a replacement for pySigma; it exists so detection logic can be
unit-tested offline against labelled events. Unsupported features raise
SigmaError instead of silently matching nothing.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

Event = dict[str, Any]
Matcher = Callable[[Event], bool]

LEVELS = ("informational", "low", "medium", "high", "critical")
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re"}


class SigmaError(ValueError):
    pass


# ----------------------------------------------------------------------------- values
def _wildcard_to_regex(value: str) -> re.Pattern[str]:
    out = []
    for ch in value:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.I | re.S)


def _value_matcher(field_name: str, modifiers: list[str], expected: Any) -> Matcher:
    unknown = set(modifiers) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaError(f"unsupported modifier(s) {sorted(unknown)} on field {field_name}")
    values = expected if isinstance(expected, list) else [expected]
    require_all = "all" in modifiers

    tests: list[Callable[[Any], bool]] = []
    for v in values:
        if v is None:
            tests.append(lambda actual: actual is None or actual == "")
            continue
        text = str(v)
        if "re" in modifiers:
            rx = re.compile(text)
            tests.append(lambda actual, rx=rx: actual is not None and rx.search(str(actual)) is not None)
            continue
        if "contains" in modifiers:
            text = f"*{text}*"
        elif "startswith" in modifiers:
            text = f"{text}*"
        elif "endswith" in modifiers:
            text = f"*{text}"
        rx = _wildcard_to_regex(text)
        tests.append(lambda actual, rx=rx: actual is not None and rx.match(str(actual)) is not None)

    def match(event: Event) -> bool:
        actual = event.get(field_name)
        results = (t(actual) for t in tests)
        return all(results) if require_all else any(results)

    return match


def _map_matcher(mapping: dict[str, Any]) -> Matcher:
    parts = []
    for key, expected in mapping.items():
        name, *mods = key.split("|")
        parts.append(_value_matcher(name, mods, expected))
    return lambda event: all(p(event) for p in parts)


def _keyword_matcher(keywords: list[Any]) -> Matcher:
    rxs = [_wildcard_to_regex(f"*{k}*") for k in keywords]
    return lambda event: any(rx.match(" ".join(str(v) for v in event.values())) for rx in rxs)


def compile_search(definition: Any) -> Matcher:
    if isinstance(definition, dict):
        return _map_matcher(definition)
    if isinstance(definition, list):
        if all(isinstance(d, dict) for d in definition):
            subs = [_map_matcher(d) for d in definition]
            return lambda e: any(s(e) for s in subs)
        if all(not isinstance(d, (dict, list)) for d in definition):
            return _keyword_matcher(definition)
    raise SigmaError(f"unsupported search definition: {definition!r}")


# ----------------------------------------------------------------------------- condition
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _ConditionParser:
    def __init__(self, text: str, searches: dict[str, Matcher]):
        self.tokens = _TOKEN.findall(text)
        self.pos = 0
        self.searches = searches
        self.used: set[str] = set()

    def peek(self) -> str | None:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Matcher:
        if not self.tokens:
            raise SigmaError("empty condition")
        expr = self._or()
        if self.peek() is not None:
            raise SigmaError(f"unexpected token '{self.tokens[self.pos]}' in condition")
        return expr

    def _or(self) -> Matcher:
        left = self._and()
        while self.peek() == "or":
            self.take()
            right = self._and()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def _and(self) -> Matcher:
        left = self._not()
        while self.peek() == "and":
            self.take()
            right = self._not()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def _not(self) -> Matcher:
        if self.peek() == "not":
            self.take()
            inner = self._not()
            return lambda e: not inner(e)
        return self._atom()

    def _atom(self) -> Matcher:
        tok = self.peek()
        if tok is None:
            raise SigmaError("condition ends unexpectedly")
        if tok == "(":
            self.take()
            inner = self._or()
            if self.peek() != ")":
                raise SigmaError("missing ')' in condition")
            self.take()
            return inner
        if tok in ("1", "any", "all") and self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].lower() == "of":
            quantifier = self.take().lower()
            self.take()  # of
            target = self.take()
            names = list(self.searches) if target.lower() == "them" else [n for n in self.searches if fnmatch.fnmatchcase(n, target)]
            if not names:
                raise SigmaError(f"'{target}' in condition matches no search identifier")
            self.used.update(names)
            subs = [self.searches[n] for n in names]
            if quantifier == "all":
                return lambda e: all(s(e) for s in subs)
            return lambda e: any(s(e) for s in subs)
        name = self.take()
        if name not in self.searches:
            raise SigmaError(f"condition references undefined search '{name}'")
        self.used.add(name)
        return self.searches[name]


# ----------------------------------------------------------------------------- rule
@dataclass
class Rule:
    path: str
    id: str
    title: str
    level: str
    logsource: dict[str, str]
    tags: list[str]
    description: str
    falsepositives: list[str]
    matcher: Matcher = field(repr=False)
    raw: dict[str, Any] = field(repr=False, default_factory=dict)

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags if t.startswith("attack.") and not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    def applies_to(self, event: Event) -> bool:
        return all(str(event.get(k, "")).lower() == str(v).lower() for k, v in self.logsource.items())

    def matches(self, event: Event) -> bool:
        return self.applies_to(event) and self.matcher(event)


def compile_rule(data: dict[str, Any], path: str = "<memory>") -> Rule:
    for key in ("title", "id", "logsource", "detection", "level"):
        if key not in data:
            raise SigmaError(f"{path}: missing required field '{key}'")
    if data["level"] not in LEVELS:
        raise SigmaError(f"{path}: invalid level '{data['level']}'")
    detection = dict(data["detection"])
    condition = detection.pop("condition", None)
    if not condition:
        raise SigmaError(f"{path}: detection has no condition")
    if isinstance(condition, list):
        raise SigmaError(f"{path}: multiple conditions are not supported")
    detection.pop("timeframe", None)
    searches = {name: compile_search(defn) for name, defn in detection.items()}
    parser = _ConditionParser(str(condition), searches)
    matcher = parser.parse()
    unused = set(searches) - parser.used
    if unused:
        raise SigmaError(f"{path}: search(es) defined but not used in condition: {sorted(unused)}")
    return Rule(path, str(data["id"]), data["title"], data["level"], dict(data["logsource"]), list(data.get("tags", [])),
                data.get("description", "").strip(), list(data.get("falsepositives", [])), matcher, data)


def load_rules(directory: str | Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(directory).glob("*.yml")):
        rules.append(compile_rule(yaml.safe_load(path.read_text(encoding="utf-8")), str(path.name)))
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise SigmaError(f"duplicate rule ids: {sorted(dupes)}")
    return rules
