"""Effective-permission model built from a parsed policy.

Semantics follow the QNX OS 8.0 System Security Guide:

* An ``allow T self:ability {...}`` block grants its abilities to root only,
  unless the block contains ``nonroot``, in which case root and non-root both
  get them ("You cannot grant an ability to non-root processes only").
* An ability entry without a subrange is granted unconditionally; ranges from
  several rules for the same ability are combined.
* ``settypeid`` and ``channel_connect`` take type names as their range.
* Rules naming an attribute apply to every type carrying that attribute;
  ``default_rules`` grants apply to every type that has an ability rule.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re

from .policy import Policy, iter_subject_types

MAX_VALUE = 2 ** 64 - 1
TYPE_RANGED = {"settypeid", "channel_connect"}
NAME_RANGED = {"gain_priv"}
SCOPES = ("root", "nonroot")

_NUM = r"(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)"
_RANGE_RE = re.compile(rf"^{_NUM}(?:(-)({_NUM})?)?$")


def _num(s: str) -> int:
    if s.lower().startswith("0x"):
        return int(s, 16)
    if len(s) > 1 and s.startswith("0"):
        return int(s, 8)
    return int(s)


@dataclass(frozen=True)
class ValueSet:
    """Set of allowed subrange values for one ability.

    ``unbounded`` means the ability is granted with no subrange at all.
    ``intervals`` are inclusive, sorted and merged.  ``names`` hold type names,
    named ranges or ability names, depending on the ability.
    """
    unbounded: bool = False
    intervals: tuple[tuple[int, int], ...] = ()
    names: frozenset[str] = frozenset()

    @staticmethod
    def everything() -> "ValueSet":
        return ValueSet(unbounded=True)

    @staticmethod
    def from_items(items: tuple[str, ...], ability: str) -> "ValueSet":
        ivs: list[tuple[int, int]] = []
        names: set[str] = set()
        for it in items:
            it = it.strip()
            m = None if ability in TYPE_RANGED | NAME_RANGED else _RANGE_RE.match(it)
            if m:
                lo = _num(m.group(1))
                if m.group(2):
                    hi = _num(m.group(3)) if m.group(3) else MAX_VALUE
                else:
                    hi = lo
                ivs.append((lo, hi))
            else:
                names.add(it)
        return ValueSet(False, _merge(ivs), frozenset(names))

    def union(self, other: "ValueSet") -> "ValueSet":
        if self.unbounded or other.unbounded:
            return ValueSet.everything()
        return ValueSet(False, _merge(list(self.intervals) + list(other.intervals)),
                        self.names | other.names)

    def minus(self, other: "ValueSet") -> "ValueSet":
        """Values allowed by ``self`` but not by ``other`` (the widening)."""
        if other.unbounded:
            return ValueSet()
        if self.unbounded:
            return ValueSet.everything()
        return ValueSet(False, _subtract(self.intervals, other.intervals),
                        self.names - other.names)

    def intersects(self, other: "ValueSet") -> bool:
        if self.is_empty() or other.is_empty():
            return False
        if self.unbounded or other.unbounded:
            return True
        if self.names & other.names:
            return True
        return any(a <= d and c <= b for a, b in self.intervals for c, d in other.intervals)

    def is_empty(self) -> bool:
        return not self.unbounded and not self.intervals and not self.names

    def contains_value(self, v: int) -> bool:
        return self.unbounded or any(lo <= v <= hi for lo, hi in self.intervals)

    def contains_name(self, n: str) -> bool:
        return self.unbounded or n in self.names

    def render(self, hexa: bool = False) -> str:
        if self.unbounded:
            return "(no subrange: unrestricted)"
        f = (lambda v: hex(v)) if hexa else str
        parts = []
        for lo, hi in self.intervals:
            if lo == hi:
                parts.append(f(lo))
            elif hi == MAX_VALUE:
                parts.append(f"{f(lo)}-")
            else:
                parts.append(f"{f(lo)}-{f(hi)}")
        parts.extend(sorted(self.names))
        return ",".join(parts)


def _merge(ivs: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    out: list[list[int]] = []
    for lo, hi in sorted(ivs):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return tuple((a, b) for a, b in out)


def _subtract(a: tuple[tuple[int, int], ...], b: tuple[tuple[int, int], ...]) -> tuple[tuple[int, int], ...]:
    res: list[tuple[int, int]] = []
    for lo, hi in a:
        cur = [(lo, hi)]
        for blo, bhi in b:
            nxt = []
            for clo, chi in cur:
                if bhi < clo or blo > chi:
                    nxt.append((clo, chi))
                    continue
                if clo < blo:
                    nxt.append((clo, blo - 1))
                if chi > bhi:
                    nxt.append((bhi + 1, chi))
            cur = nxt
        res.extend(cur)
    return _merge(res)


@dataclass
class TypeGrants:
    name: str
    declared: bool = False
    attributes: tuple[str, ...] = ()
    # ability -> scope -> ValueSet
    abilities: dict[str, dict[str, ValueSet]] = field(default_factory=dict)
    flags: dict[str, set[str]] = field(default_factory=dict)        # ability -> {unlock, noinherit}
    denied: set[str] = field(default_factory=set)
    attach: set[tuple[str, str, str]] = field(default_factory=set)   # (ftype, path, channel type or '')
    links: set[str] = field(default_factory=set)
    derives: set[tuple[str, str]] = field(default_factory=set)       # (name, target type)
    connect_rules: set[tuple[str, str, str]] = field(default_factory=set)  # (object, class, perm)
    spawn_types: set[str] = field(default_factory=set)
    src: dict[tuple, int] = field(default_factory=dict)              # item key -> source line

    def grant(self, ability: str, scope: str, vs: ValueSet, line: int) -> None:
        cur = self.abilities.setdefault(ability, {})
        cur[scope] = cur[scope].union(vs) if scope in cur else vs
        self.src.setdefault(("ability", ability, scope), line)

    def connect_targets(self) -> dict[str, str]:
        """Channel types this type may connect to -> how (for display)."""
        out: dict[str, str] = {}
        for scope in SCOPES:
            vs = self.abilities.get("channel_connect", {}).get(scope)
            if vs is None:
                continue
            if vs.unbounded:
                out["*"] = f"channel_connect ({scope})"
            for n in vs.names:
                out.setdefault(n, f"channel_connect ({scope})")
        for obj, cls, perm in self.connect_rules:
            if cls == "channel" and perm == "connect":
                out.setdefault(obj, "allow ... :channel connect")
        return out

    def settype_targets(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for scope in SCOPES:
            vs = self.abilities.get("settypeid", {}).get(scope)
            if vs is None:
                continue
            if vs.unbounded:
                out["*"] = scope
            for n in vs.names:
                out.setdefault(n, scope)
        for t in self.spawn_types:
            out.setdefault(t, "default_spawn_type")
        return out


@dataclass
class Model:
    policy: Policy
    types: dict[str, TypeGrants]
    dynamic_defaults: dict[str, tuple[str, ...] | None]

    def get(self, name: str) -> TypeGrants:
        return self.types.get(name) or TypeGrants(name)


def build_model(pol: Policy) -> Model:
    types: dict[str, TypeGrants] = {}

    def tg(name: str) -> TypeGrants:
        if name not in types:
            types[name] = TypeGrants(name)
        return types[name]

    for name, attrs in pol.types.items():
        g = tg(name)
        g.declared = True
        g.attributes = attrs

    for rule in pol.ability_rules:
        scopes = SCOPES if rule.nonroot else ("root",)
        for t in iter_subject_types(pol, rule.subjects):
            g = tg(t)
            for e in rule.entries:
                if e.negated:
                    g.denied.add(e.name)
                    g.src.setdefault(("deny", e.name), e.line)
                    continue
                vs = ValueSet.everything() if e.ranges is None else ValueSet.from_items(e.ranges, e.name)
                for s in scopes:
                    g.grant(e.name, s, vs, e.line)
                fl = g.flags.setdefault(e.name, set())
                if rule.unlock:
                    fl.add("unlock")
                if rule.noinherit:
                    fl.add("noinherit")
    for rule in pol.attach_rules:
        for t in iter_subject_types(pol, rule.subjects):
            key = (rule.ftype, rule.path, rule.channel_type or "")
            tg(t).attach.add(key)
            tg(t).src.setdefault(("attach",) + key, rule.line)
    for rule in pol.link_rules:
        for t in iter_subject_types(pol, rule.subjects):
            tg(t).links.add(rule.path)
            tg(t).src.setdefault(("link", rule.path), rule.line)
    for rule in pol.derive_rules:
        for t in iter_subject_types(pol, rule.sources):
            for n in rule.names:
                tg(t).derives.add((n, rule.target))
                tg(t).src.setdefault(("derive", n, rule.target), rule.line)
    for rule in pol.connect_rules:
        for t in iter_subject_types(pol, rule.subjects):
            for o in rule.objects:
                for c in rule.classes:
                    for p in rule.perms or ("",):
                        tg(t).connect_rules.add((o, c, p))
                        tg(t).src.setdefault(("connect", o, c, p), rule.line)
    for rule in pol.spawn_type_rules:
        tg(rule.source).spawn_types.add(rule.target)
        tg(rule.source).src.setdefault(("spawn_type", rule.target), rule.line)

    # default_rules: granted to every type that has an ability rule of its own
    dr = types.get("default_rules")
    if dr is not None and dr.abilities:
        have_rules = {t for r in pol.ability_rules for t in iter_subject_types(pol, r.subjects)}
        for t in have_rules - {"default_rules"}:
            for ab, scopes in dr.abilities.items():
                for s, vs in scopes.items():
                    tg(t).grant(ab, s, vs, dr.src.get(("ability", ab, s), 0))

    dyn = {d.name: d.default_allow for d in pol.ability_decls.values()}
    return Model(pol, types, dyn)


def reachable_types(model: Model, start: str) -> dict[str, list[str]]:
    """Types ``start`` can become via settypeid / default_spawn_type, with the
    shortest path to each.  ``*`` (settypeid with no subrange) reaches all."""
    paths: dict[str, list[str]] = {start: [start]}
    frontier = [start]
    all_types = list(model.types)
    while frontier:
        cur = frontier.pop(0)
        targets = model.get(cur).settype_targets()
        nxt = all_types if "*" in targets else list(targets)
        for t in nxt:
            if t not in paths:
                paths[t] = paths[cur] + [t]
                frontier.append(t)
    return paths


def union_models(models: list[Model]) -> Model:
    """Everything any of the models grants (used to merge per-phase snapshots
    and to propose an updated baseline).  Source lines are not kept."""
    from .policy import Policy
    merged: dict[str, TypeGrants] = {}
    dyn: dict[str, tuple[str, ...] | None] = {}
    pol = Policy(source_name="+".join(m.policy.source_name for m in models))
    for m in models:
        for name, attrs in m.policy.types.items():
            prev = pol.types.get(name, ())
            pol.types[name] = tuple(dict.fromkeys(prev + attrs))
        pol.attributes |= m.policy.attributes
        pol.ranges |= m.policy.ranges
        pol.classes.update(m.policy.classes)
        seen = {o.text for o in pol.opaque}
        pol.opaque.extend(o for o in m.policy.opaque if o.text not in seen)
        for name, d in m.policy.ability_decls.items():
            pol.ability_decls.setdefault(name, d)
        for name, allow in m.dynamic_defaults.items():
            cur = dyn.get(name)
            if allow is None:
                dyn.setdefault(name, None)
            else:
                dyn[name] = tuple(dict.fromkeys((cur or ()) + allow))
        for name, g in m.types.items():
            t = merged.setdefault(name, TypeGrants(name))
            t.declared |= g.declared
            t.attributes = tuple(dict.fromkeys(t.attributes + g.attributes))
            for ab, scopes in g.abilities.items():
                for s, vs in scopes.items():
                    t.grant(ab, s, vs, 0)
            for ab, fl in g.flags.items():
                t.flags.setdefault(ab, set()).update(fl)
            t.denied |= g.denied
            t.attach |= g.attach
            t.links |= g.links
            t.derives |= g.derives
            t.connect_rules |= g.connect_rules
            t.spawn_types |= g.spawn_types
    for t in merged.values():
        t.src = {}
    return Model(pol, merged, dyn)


def filter_model(model: Model, patterns: list[str]) -> Model:
    """Keep only types whose name matches one of the fnmatch patterns."""
    import fnmatch
    keep = {n: g for n, g in model.types.items() if any(fnmatch.fnmatchcase(n, p) for p in patterns)}
    return Model(model.policy, keep, model.dynamic_defaults)
