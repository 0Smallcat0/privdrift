"""Parse the unsuccessful calls secpolgenerate writes to /dev/secpolgenerate/errors.

On a target whose types are restricted to a policy (``mkqnximage
--secpol=develop``), every privilege the policy lacks is refused by the kernel
and logged as a line such as::

    2026-11-05 06:39:32 vsigd-v2 (pid:1490966 type:vsigd_t) failed to use ability mem_phys:4275044352-4275048447 as non-root

followed, at the end of the file, by the rules that would have allowed it.
Calls that failed for other reasons are logged in the same format without
a suggested rule.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass

_LINE = re.compile(r"^(?P<when>\S+ \S+) (?P<proc>\S+) \(pid:(?P<pid>\d+)(?: uid:(?P<uid>\d+))? "
                   r"type:(?P<type>[^)\s]+)\) failed to (?P<what>.+)$")


@dataclass(frozen=True)
class Denial:
    when: str
    process: str
    pid: int
    uid: int | None
    type: str
    what: str

    def as_dict(self) -> dict:
        return {"when": self.when, "process": self.process, "pid": self.pid, "uid": self.uid,
                "type": self.type, "what": self.what}


def parse_denials(lines: list[str]) -> list[Denial]:
    out = []
    for line in lines:
        m = _LINE.match(line.strip())
        if m:
            out.append(Denial(m["when"], m["proc"], int(m["pid"]), int(m["uid"]) if m["uid"] else None,
                              m["type"], m["what"]))
    return out


def filter_denials(denials: list[Denial], patterns: list[str] | None) -> list[Denial]:
    if not patterns:
        return denials
    return [d for d in denials if any(fnmatch.fnmatchcase(d.type, p) for p in patterns)]


_RULE_HEAD = re.compile(r"^allow(?:_attach|_link)?\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def suggested_types(lines: list[str]) -> set[str]:
    """Types for which secpolgenerate appended suggested rules to the errors
    file (``# === Rules for type T`` followed by ``allow ...`` blocks)."""
    return {m[1] for m in (_RULE_HEAD.match(l.strip()) for l in lines) if m}


def _suggested_items(lines: list[str]) -> list[tuple[str, str, str]]:
    """(type, key, call) for every rule secpolgenerate suggested; *key* is the
    ability name or path a log line about it would mention."""
    from .model import build_model           # local: denials stays importable on its own
    from .policy import PolicyError, parse_policy
    text = "\n".join(l for l in lines if not _LINE.match(l.strip()))
    try:
        m = build_model(parse_policy(text, "errors.txt"))
    except PolicyError:
        return []
    out = []
    for t, g in sorted(m.types.items()):
        for ab, scopes in sorted(g.abilities.items()):
            vs = scopes.get("nonroot") or scopes.get("root")
            call = f"use ability {ab}" + ("" if vs.unbounded else f":{vs.render()}")
            out.append((t, ab, call + (" as non-root" if "nonroot" in scopes else " as root")))
        for f, path, _ in sorted(g.attach):
            out.append((t, path, f"attach to path {path}"))
        for path in sorted(g.links):
            out.append((t, path, f"link {path}"))
    return out


def classify(phases: list[tuple[str, list[str]]], patterns: list[str] | None
             ) -> tuple[list[tuple[str, Denial]], list[tuple[str, Denial]]]:
    """Split each phase's unsuccessful calls into (refused, other).

    *refused*: secpolgenerate suggested a rule for the type, i.e. the policy
    is what failed the call (seen on enforcing images for missing abilities
    and attach rules).  *other*: no rule suggested, so changing the policy
    would not fix it; these also appear on unrestricted images, e.g.
    ``io-sock ... failed to access /dev/usb/io-usb-otg`` at every boot.

    secpolgenerate keeps only the latest 100 log lines, and a busy boot can
    push a refusal out while its suggested rule stays.  A suggested rule
    that no kept line mentions is reported as a refusal of its own."""
    refused, other = [], []
    for name, lines in phases:
        sug = suggested_types(lines)
        kept = filter_denials(parse_denials(lines), patterns)
        for d in kept:
            (refused if d.type in sug else other).append((name, d))
        for t, key, call in _suggested_items(lines):
            if patterns and not any(fnmatch.fnmatchcase(t, p) for p in patterns):
                continue
            if not any(d.type == t and key in d.what for d in kept):
                refused.append((name, Denial("", "(log line not kept)", 0, None, t, call)))
    return refused, other
