"""Limited Sigma loader.

Supported: selections made of `field`, `field|contains`, `|startswith`, `|endswith`, `|contains|all`
(values: scalar or list; lists are OR-ed), and conditions built from selection names with and / or / not
and parentheses. Anything else (e.g. `1 of selection*`, aggregations, `|re`) is skipped with a warning.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from .base import DetectionContext, FindingCandidate, Rule, lc, REGISTRY

log = logging.getLogger("incidentreplay.sigma")

FIELD_MAP = {
    "image": "process_path", "commandline": "command_line", "parentimage": "parent_process_path",
    "targetfilename": "file_path", "targetobject": "registry_key", "destinationip": "dst_ip",
    "destinationport": "dst_port", "destinationhostname": "domain", "queryname": "domain", "user": "user",
    "targetimage": "target_image", "eventid": "event_code", "computer": "host", "processid": "process_id",
    "parentprocessid": "parent_process_id", "originalfilename": "process_name",
}
SEVERITY = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


class SigmaUnsupported(Exception):
    pass


def _match(value: Any, modifiers: list[str], patterns: list[Any]) -> bool:
    v = "" if value is None else str(value).lower()
    results = []
    for p in patterns:
        p = "" if p is None else str(p).lower()
        if "contains" in modifiers:
            results.append(p in v)
        elif "startswith" in modifiers:
            results.append(v.startswith(p))
        elif "endswith" in modifiers:
            results.append(v.endswith(p))
        elif "re" in modifiers:
            raise SigmaUnsupported("regex modifier")
        else:
            results.append(v == p)
    if not results:
        return False
    return all(results) if "all" in modifiers else any(results)


def _eval_selection(sel: Any, event: dict) -> bool:
    if isinstance(sel, list):  # list of maps = OR
        return any(_eval_selection(s, event) for s in sel)
    if not isinstance(sel, dict):
        raise SigmaUnsupported("keyword selections")
    for key, patterns in sel.items():
        name, *mods = str(key).split("|")
        col = FIELD_MAP.get(name.lower())
        if not col:
            raise SigmaUnsupported(f"field {name}")
        pats = patterns if isinstance(patterns, list) else [patterns]
        if not _match(event.get(col), [m.lower() for m in mods], pats):
            return False
    return True


class _Cond:
    """Tiny recursive-descent parser for `a and not b`, `a or b`, parentheses."""

    def __init__(self, text: str, names: set[str]):
        self.tokens = TOKEN_RE.findall(text)
        if re.search(r"[|*]|\b(?:of|count|near)\b", text, re.I) and not set(self.tokens) <= names | {"and", "or", "not", "(", ")"}:
            raise SigmaUnsupported(f"condition '{text}'")
        self.pos = 0
        self.names = names

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def eat(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self):
        node = self.or_()
        if self.peek() is not None:
            raise SigmaUnsupported("trailing tokens in condition")
        return node

    def or_(self):
        left = self.and_()
        while (self.peek() or "").lower() == "or":
            self.eat()
            right = self.and_()
            left = ("or", left, right)
        return left

    def and_(self):
        left = self.not_()
        while (self.peek() or "").lower() == "and":
            self.eat()
            right = self.not_()
            left = ("and", left, right)
        return left

    def not_(self):
        if (self.peek() or "").lower() == "not":
            self.eat()
            return ("not", self.not_())
        return self.atom()

    def atom(self):
        tok = self.peek()
        if tok is None:
            raise SigmaUnsupported("unexpected end of condition")
        if tok == "(":
            self.eat()
            node = self.or_()
            if self.peek() != ")":
                raise SigmaUnsupported("unbalanced parentheses")
            self.eat()
            return node
        self.eat()
        if tok not in self.names:
            raise SigmaUnsupported(f"unknown selection {tok}")
        return ("sel", tok)


def _eval(node, results: dict[str, bool]) -> bool:
    kind = node[0]
    if kind == "sel":
        return results[node[1]]
    if kind == "not":
        return not _eval(node[1], results)
    if kind == "and":
        return _eval(node[1], results) and _eval(node[2], results)
    return _eval(node[1], results) or _eval(node[2], results)


class SigmaRule(Rule):
    def __init__(self, doc: dict, source: str):
        det = doc.get("detection") or {}
        cond = det.get("condition")
        if not isinstance(cond, str):
            raise SigmaUnsupported("condition must be a single string")
        self.selections = {k: v for k, v in det.items() if k != "condition"}
        self.tree = _Cond(cond, set(self.selections)).parse()
        self.id = "SIGMA-" + str(doc.get("id", Path(source).stem))[:12]
        self.name = doc.get("title", self.id)
        self.description = doc.get("description", "")
        self.severity = SEVERITY.get(str(doc.get("level", "medium")).lower(), "medium")
        tags = [str(t).lower() for t in doc.get("tags", [])]
        tactic = next((t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not re.match(r"attack\.t\d", t)), "")
        self.tactic = tactic.replace("_", " ").title().replace("And", "and")
        tech = next((t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d", t)), "")
        self.technique = tech.replace(".", ".", 1)
        self.technique_name = doc.get("title", "")

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        hits: dict[tuple, list[dict]] = defaultdict(list)
        for e in ctx.events:
            try:
                results = {name: _eval_selection(sel, e) for name, sel in self.selections.items()}
            except SigmaUnsupported:
                return []
            if _eval(self.tree, results):
                hits[(e.get("host"), lc(e.get("user")), lc(e.get("process_name")))].append(e)
        out = []
        for (host, _u, proc), evs in hits.items():
            out.append(self.make(
                evs, title=f"{self.name} on {host}",
                explanation=f"Sigma rule '{self.name}' matched {len(evs)} event(s) involving {proc or 'unknown process'}. {self.description}".strip(),
                key=f"{proc}", confidence="medium", score=0.5,
                entities={"process_path": evs[0].get("process_path"), "pid": evs[0].get("process_id"), "command_line": (evs[0].get("command_line") or "")[:240]},
            ))
        return out


def load_sigma_rules(directory: Path) -> list[SigmaRule]:
    rules: list[SigmaRule] = []
    if not directory.is_dir():
        return rules
    for path in sorted(directory.glob("*.y*ml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                raise SigmaUnsupported("not a mapping")
            rules.append(SigmaRule(doc, str(path)))
        except (SigmaUnsupported, yaml.YAMLError, KeyError, TypeError) as exc:
            log.warning("Skipping Sigma rule %s: unsupported or invalid (%s)", path.name, exc)
    return rules
