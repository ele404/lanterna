"""Motore a regole: deterministico, offline, spiegabile.

Carica le regole YAML, le valida contro lo schema, e per ogni host/servizio
dello stato produce suggerimenti. Ogni suggerimento porta con se' il perche' e
l'id della regola che lo ha generato. Nessuna chiamata di rete, nessun LLM qui.
"""

from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

import yaml

from ..models import Suggestion

_PLACEHOLDER = re.compile(r"\{([a-zA-Z_][\w.]*)\}")


class RuleError(ValueError):
    """Una regola malformata: si fallisce forte, non si indovina."""


@dataclass
class Rule:
    id: str
    when: Dict[str, Any]
    suggest: List[Dict[str, str]]
    level: str = "ejpt"
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    @property
    def scope(self) -> str:
        # se tutte le condizioni guardano solo l'host, la regola e' per host
        if self.when and all(k.startswith("host.") for k in self.when):
            return "host"
        return "service"

    def matches(self, ctx: Mapping[str, Any]) -> bool:
        return all(_match_value(expected, _resolve(path, ctx))
                   for path, expected in self.when.items())

    def build(self, host: Mapping[str, Any], service: Optional[Mapping[str, Any]],
              ctx: Mapping[str, Any]) -> List[Suggestion]:
        out = []
        for entry in self.suggest:
            out.append(Suggestion(
                rule_id=self.id,
                text=_render(entry["text"], ctx),
                why=entry["why"],
                origin="rule",
                host_id=host.get("id"),
                service_id=service.get("id") if service else None,
            ))
        return out


def _resolve(path: str, ctx: Mapping[str, Any]) -> Any:
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _match_value(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict) and "not_contains" in expected:
        # vale anche quando il dato manca: "non risulta Linux" non e' "e' Windows", e la regola
        # deve restare un candidato finche' non si sa
        words = expected["not_contains"]
        words = words if isinstance(words, list) else [words]
        return not any(str(w).lower() in str(actual or "").lower() for w in words)
    if actual is None:
        return False
    if isinstance(expected, dict):
        if "contains" in expected:
            return str(expected["contains"]).lower() in str(actual).lower()
        if "in" in expected:
            return actual in expected["in"] or str(actual) in [str(x) for x in expected["in"]]
        return False
    if isinstance(expected, bool):
        return bool(actual) == expected
    if isinstance(expected, int):
        try:
            return int(actual) == expected
        except (TypeError, ValueError):
            return False
    return str(actual).lower() == str(expected).lower()


def _render(text: str, ctx: Mapping[str, Any]) -> str:
    def sub(m):
        val = _resolve(m.group(1), ctx)
        return str(val) if val is not None else m.group(0)
    return _PLACEHOLDER.sub(sub, text)


def _validate(raw: Any, source: str) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"{source}: a rule must be a dictionary, found {type(raw).__name__}")
    for key in ("id", "when", "suggest"):
        if key not in raw:
            raise RuleError(f"{source}: rule without '{key}'")
    if not isinstance(raw["when"], dict) or not raw["when"]:
        raise RuleError(f"{source}: '{raw['id']}' has an empty or invalid 'when'")
    if not isinstance(raw["suggest"], list) or not raw["suggest"]:
        raise RuleError(f"{source}: '{raw['id']}' has an empty or invalid 'suggest'")
    for s in raw["suggest"]:
        if not isinstance(s, dict) or "text" not in s or "why" not in s:
            raise RuleError(f"{source}: '{raw['id']}' has a suggestion without 'text' or 'why'")
    return Rule(
        id=str(raw["id"]),
        when=raw["when"],
        suggest=raw["suggest"],
        level=str(raw.get("level", "ejpt")),
        references=list(raw.get("references", [])),
        tags=list(raw.get("tags", [])),
    )


def load_rules(rules_dir: Optional[str] = None) -> List[Rule]:
    base = pathlib.Path(rules_dir) if rules_dir else pathlib.Path(__file__).parent / "rules"
    rules: List[Rule] = []
    seen = set()
    for path in sorted(base.glob("*.yaml")):
        docs = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(docs, list):
            raise RuleError(f"{path.name}: the file must contain a list of rules")
        for raw in docs:
            rule = _validate(raw, path.name)
            if rule.id in seen:
                raise RuleError(f"{path.name}: duplicate rule id '{rule.id}'")
            seen.add(rule.id)
            rules.append(rule)
    return rules


def run(rules: List[Rule], hosts: List[tuple]) -> List[Suggestion]:
    """hosts: lista di (host_dict, [service_dict]). Ordine deterministico."""
    out: List[Suggestion] = []
    for host, services in hosts:
        for rule in rules:
            if rule.scope == "host":
                ctx = {"host": host, "service": {}}
                if rule.matches(ctx):
                    out.extend(rule.build(host, None, ctx))
            else:
                for svc in services:
                    ctx = {"host": host, "service": svc}
                    if rule.matches(ctx):
                        out.extend(rule.build(host, svc, ctx))
    return out
