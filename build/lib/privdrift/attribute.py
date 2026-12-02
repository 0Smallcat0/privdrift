"""Attribute each privilege change to the test phase(s) that exercised it.

On the target, ``secpolgenerate -C clear used`` makes the generator forget
what it has observed; the policy read from ``/dev/secpolgenerate/policy``
after a phase therefore holds only rules that phase needed.  Given one such
snapshot per phase, a widening change is attributed to every phase whose
snapshot contains an overlapping grant.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .diff import Change
from .model import Model, ValueSet, build_model
from .policy import parse_policy


@dataclass
class Phase:
    name: str
    model: Model
    errors: list[str]
    # True when the target restricts types to a policy (mkqnximage
    # --secpol=develop): secpolgenerate then lists only the rules the
    # policy lacked ("policy updates"), not everything the phase used.
    delta: bool = False


_DELTA_HEADER = "represents policy updates"


def load_phases(root: Path) -> list[Phase]:
    """Read ``root/<phase>/policy.txt`` (and optional ``errors.txt``), in
    lexical order of the phase directory names."""
    phases = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        pol = d / "policy.txt"
        if not pol.exists():
            continue
        errs = []
        ef = d / "errors.txt"
        if ef.exists():
            errs = [l for l in ef.read_text(encoding="utf-8", errors="replace").splitlines()
                    if l.strip() and not l.startswith("#")]
        text = pol.read_text(encoding="utf-8")
        head = " ".join(text.splitlines()[:3])
        phases.append(Phase(d.name, build_model(parse_policy(text, str(pol))), errs, _DELTA_HEADER in head))
    return phases


def _present(ch: Change, m: Model) -> bool:
    g = m.types.get(ch.type)
    if ch.kind in ("reach_gained", "reach_widened"):
        return False
    if ch.kind == "dynamic_default":        # an ability declaration, not a type's rule
        return ch.scope in (m.dynamic_defaults.get(ch.item) or ())
    if g is None:
        return False
    if ch.kind in ("ability_added", "ability_widened", "ability_to_nonroot"):
        vs = g.abilities.get(ch.item, {}).get(ch.scope or "root", ValueSet())
        return vs.intersects(ch.values) if ch.values is not None else not vs.is_empty()
    if ch.kind == "attach_added":
        return any((f"{f}:{p}" if f else p) == ch.item for f, p, _ in g.attach)
    if ch.kind == "link_added":
        return ch.item in g.links
    if ch.kind == "derive_added":
        # secpolgenerate repeats derive rules in every snapshot; what a phase
        # actually used is the settypeid edge into the derived type.
        name, target = ch.item.split("->", 1)
        return (name, target) in g.derives and target in g.settype_targets()
    if ch.kind == "type_added":
        return bool(g.abilities or g.attach or g.links)
    return False


def _source(ch: Change, p: Phase) -> str:
    if ch.kind == "dynamic_default":
        decl = p.model.policy.ability_decls.get(ch.item)
        return f"{p.name}/policy.txt:{decl.line}" if decl and decl.line else ""
    g = p.model.types.get(ch.type)
    if g is None:
        return ""
    keys = {
        "ability_added": ("ability", ch.item, ch.scope), "ability_widened": ("ability", ch.item, ch.scope),
        "ability_to_nonroot": ("ability", ch.item, ch.scope), "link_added": ("link", ch.item),
    }
    key = keys.get(ch.kind)
    if ch.kind == "attach_added":
        key = next((("attach", f, pa, c) for f, pa, c in g.attach if (f"{f}:{pa}" if f else pa) == ch.item), None)
    if ch.kind == "derive_added":
        key = ("derive",) + tuple(ch.item.split("->", 1))
    line = g.src.get(key, 0) if key else 0
    return f"{p.name}/policy.txt:{line}" if line else ""


def attribute(changes: list[Change], phases: list[Phase]) -> list[Change]:
    for ch in changes:
        if not ch.widening:
            continue
        ch.phases = [p.name for p in phases if _present(ch, p.model)]
        if ch.phases and not ch.source:
            first = next(p for p in phases if p.name == ch.phases[0])
            ch.source = _source(ch, first)
        if ch.kind in ("reach_gained", "reach_widened"):
            # attribute to phases that used the settypeid edge into the target
            for p in phases:
                g = p.model.types.get(ch.type)
                if g and ch.item in g.settype_targets():
                    ch.phases.append(p.name)
            ch.source = ch.source or _reach_source(ch, phases)
    return changes


def _reach_source(ch: Change, phases: list[Phase]) -> str:
    """Point an escalation path at the line granting the first privilege it
    yields in the target type, e.g. ``vsigd_t``'s ``mem_phys`` rule for
    "becoming vsigd_t now also yields mem_phys:..."."""
    _, sep, items = ch.detail.partition(" yields " if ch.kind == "reach_widened" else ", gaining ")
    names = [i.split(":", 1)[0].strip() for i in items.split(", ")] if sep else []
    for p in phases:
        g = p.model.types.get(ch.item)
        for name in names if g else ():
            line = g.src.get(("ability", name, "nonroot")) or g.src.get(("ability", name, "root"))
            if line:
                return f"{p.name}/policy.txt:{line}"
    return ""
