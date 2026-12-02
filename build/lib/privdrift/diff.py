"""Semantic comparison of two QNX security policies.

Every difference in what a type may do becomes a :class:`Change`.  Added
privileges ("widening") are what a merge gate cares about; removals are
reported as information.  Statements the parser keeps opaque are compared by
text and reported with tier ``unknown`` so they always need a human.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import catalog
from .model import Model, TypeGrants, ValueSet, SCOPES, reachable_types

TIERS = ("critical", "elevated", "unknown", "routine", "info")
ADDRESS_ABILITIES = {"mem_phys", "mem_add", "map_fixed", "mem_lock", "prot_exec", "prot_write_and_exec"}


@dataclass
class Change:
    kind: str            # e.g. ability_added, attach_added, reach_gained
    type: str
    item: str            # ability name, path, target type ...
    detail: str          # human readable
    tier: str
    widening: bool
    scope: str = ""
    values: ValueSet | None = None
    new_line: int = 0
    base_line: int = 0
    phases: list[str] = field(default_factory=list)
    source: str = ""        # where in the observed evidence this was seen

    def key(self) -> tuple:
        return (self.kind, self.type, self.item, self.scope)

    def as_dict(self) -> dict:
        d = {
            "kind": self.kind, "type": self.type, "item": self.item,
            "detail": self.detail, "tier": self.tier, "widening": self.widening,
            "scope": self.scope, "new_line": self.new_line, "base_line": self.base_line,
            "phases": self.phases, "source": self.source,
        }
        if self.values is not None:
            d["values"] = self.values.render()
        return d


def _tier_for_ability(name: str, widened: ValueSet) -> tuple[str, str]:
    inf = catalog.info(name)
    note = ""
    tier = inf.tier
    if name in catalog.ROOT_IDS and widened.contains_value(0):
        tier, note = "critical", " -- includes ID 0 (root)"
    if name == "chroot" and widened.contains_value(1):
        tier, note = "critical", " -- subrange 1 allows escaping the current root"
    if name == "gain_priv" and widened.names and all(catalog.info(n).tier == "routine" for n in widened.names):
        # declaring that a switch may gain only non-privileged abilities
        tier, note = "routine", " -- non-privileged abilities only"
    if widened.unbounded and inf.subrange and tier != "critical":
        note = f" -- with no subrange (any {inf.subrange})"
    return tier, note


def _attach_tier(ftype: str, path: str) -> str:
    if ftype.startswith("*") or path in ("/", "/...") or path.endswith("/...") and path.count("/") <= 2:
        return "critical"
    return "elevated"


def _link_tier(path: str) -> str:
    if path.startswith("/proc/boot") or "ldqnx" in path or path.startswith("/usr/lib") or path.startswith("/system/lib"):
        return "critical"
    return "elevated"


def diff_models(base: Model, new: Model, reach: bool = True) -> list[Change]:
    changes: list[Change] = []
    names = sorted(set(base.types) | set(new.types))
    for t in names:
        b, n = base.get(t), new.get(t)
        if t not in base.types and n.declared:
            changes.append(Change("type_added", t, t, f"new security type {t}", "info", True,
                                  new_line=new.policy.type_lines.get(t, 0)))
        if t not in new.types and b.declared:
            changes.append(Change("type_removed", t, t, f"type {t} no longer declared", "info", False,
                                  base_line=base.policy.type_lines.get(t, 0)))
        changes.extend(_diff_abilities(b, n, new.dynamic_defaults))
        changes.extend(_diff_sets(b, n))
    changes.extend(_diff_dynamic_defaults(base, new))
    changes.extend(_diff_opaque(base, new))
    if reach:
        changes.extend(_diff_reach(base, new))
    return sorted(changes, key=lambda c: (not c.widening, TIERS.index(c.tier), c.type, c.kind, c.item))


def _diff_abilities(b: TypeGrants, n: TypeGrants, defaults: dict | None = None) -> list[Change]:
    out: list[Change] = []
    defaults = defaults or {}
    for ab in sorted(set(b.abilities) | set(n.abilities)):
        # A nonroot block grants to root as well, so root >= nonroot.  Report
        # the non-root widening once, and only the root-only remainder for root.
        gain_nr = n.abilities.get(ab, {}).get("nonroot", ValueSet()).minus(
            b.abilities.get(ab, {}).get("nonroot", ValueSet()))
        lost_nr = b.abilities.get(ab, {}).get("nonroot", ValueSet()).minus(
            n.abilities.get(ab, {}).get("nonroot", ValueSet()))
        for scope in ("nonroot", "root"):
            bv = b.abilities.get(ab, {}).get(scope, ValueSet())
            nv = n.abilities.get(ab, {}).get(scope, ValueSet())
            gained = nv.minus(bv)
            lost = bv.minus(nv)
            if scope == "root":
                gained = gained.minus(gain_nr)
                lost = lost.minus(lost_nr)
            who = "root and non-root" if scope == "nonroot" else "root only"
            line = n.src.get(("ability", ab, scope), 0)
            if not gained.is_empty() and scope in (defaults.get(ab) or ()):
                out.append(Change("ability_default", n.name, ab,
                                  f"{ab} listed explicitly ({who}); the policy already allows it to "
                                  f"{' and '.join(defaults[ab])} by default, so nothing changes",
                                  "info", False, scope, gained, new_line=line))
                gained = ValueSet()
            if not gained.is_empty():
                tier, note = _tier_for_ability(ab, gained)
                if bv.is_empty():
                    kind = "ability_added"
                    if scope == "nonroot" and not b.abilities.get(ab, {}).get("root", ValueSet()).is_empty():
                        kind = "ability_to_nonroot"
                        detail = f"{ab} now also granted when non-root"
                    else:
                        detail = f"{ab} granted ({who})"
                else:
                    kind = "ability_widened"
                    detail = f"{ab} range widened ({who})"
                vals = "" if gained.unbounded else f": +{gained.render(hexa=ab in ADDRESS_ABILITIES)}"
                out.append(Change(kind, n.name, ab, f"{detail}{vals}{note}; {catalog.info(ab).does}",
                                  tier, True, scope, gained, new_line=line))
            if not lost.is_empty():
                out.append(Change("ability_narrowed" if not nv.is_empty() else "ability_removed",
                                  n.name or b.name, ab,
                                  f"{ab} no longer needed ({who}): -{lost.render()}", "info", False,
                                  scope, lost, base_line=b.src.get(("ability", ab, scope), 0)))
        bf, nf = b.flags.get(ab, set()), n.flags.get(ab, set())
        for fl in sorted(nf - bf):
            if ab in n.abilities:
                out.append(Change("ability_flag", n.name, ab, f"{ab} is now '{fl}'"
                                  + (" (process may change it at run time)" if fl == "unlock" else
                                     " (not inherited; subranges dropped on spawn and the ability unlocks)"),
                                  "elevated", True, new_line=n.src.get(("ability", ab, "root"), 0)))
    for ab in sorted(b.denied - n.denied):
        out.append(Change("deny_removed", n.name or b.name, ab, f"explicit denial -{ab} removed",
                          catalog.info(ab).tier, True, base_line=b.src.get(("deny", ab), 0)))
    for ab in sorted(n.denied - b.denied):
        out.append(Change("deny_added", n.name, ab, f"explicit denial -{ab} added", "info", False,
                          new_line=n.src.get(("deny", ab), 0)))
    return out


def _diff_sets(b: TypeGrants, n: TypeGrants) -> list[Change]:
    out: list[Change] = []
    t = n.name or b.name
    for key in sorted(n.attach - b.attach):
        ftype, path, chan = key
        shown = f"{ftype}:{path}" if ftype else path
        extra = f" (channel type {chan})" if chan else ""
        out.append(Change("attach_added", t, shown, f"may attach a channel at {shown}{extra}",
                          _attach_tier(ftype, path), True, new_line=n.src.get(("attach",) + key, 0)))
    for key in sorted(b.attach - n.attach):
        ftype, path, chan = key
        shown = f"{ftype}:{path}" if ftype else path
        out.append(Change("attach_removed", t, shown, f"attach at {shown} no longer needed", "info", False,
                          base_line=b.src.get(("attach",) + key, 0)))
    for p in sorted(n.links - b.links):
        out.append(Change("link_added", t, p, f"may create a procmgr symlink / link at {p}",
                          _link_tier(p), True, new_line=n.src.get(("link", p), 0)))
    for p in sorted(b.links - n.links):
        out.append(Change("link_removed", t, p, f"link at {p} no longer needed", "info", False,
                          base_line=b.src.get(("link", p), 0)))
    for name, target in sorted(n.derives - b.derives):
        out.append(Change("derive_added", t, f"{name}->{target}",
                          f"derive_type: '{name}' now transitions to {target}", "elevated", True,
                          new_line=n.src.get(("derive", name, target), 0)))
    for name, target in sorted(b.derives - n.derives):
        out.append(Change("derive_removed", t, f"{name}->{target}", f"derive_type '{name}'->{target} removed",
                          "info", False, base_line=b.src.get(("derive", name, target), 0)))
    for o, c, p in sorted(n.connect_rules - b.connect_rules):
        out.append(Change("connect_added", t, f"{o}:{c} {p}".strip(), f"allow {t} {o}:{c} {p}".strip(),
                          "elevated", True, new_line=n.src.get(("connect", o, c, p), 0)))
    for o, c, p in sorted(b.connect_rules - n.connect_rules):
        out.append(Change("connect_removed", t, f"{o}:{c} {p}".strip(), f"rule {o}:{c} {p} removed".strip(),
                          "info", False, base_line=b.src.get(("connect", o, c, p), 0)))
    for s in sorted(n.spawn_types - b.spawn_types):
        out.append(Change("spawn_type_added", t, s, f"children are forced to type {s}", "elevated", True,
                          new_line=n.src.get(("spawn_type", s), 0)))
    return out


def _diff_dynamic_defaults(base: Model, new: Model) -> list[Change]:
    out = []
    for name in sorted(set(base.dynamic_defaults) | set(new.dynamic_defaults)):
        bd = set(base.dynamic_defaults.get(name) or ())
        nd = set(new.dynamic_defaults.get(name) or ())
        for who in sorted(nd - bd):
            out.append(Change("dynamic_default", "(all types)", name,
                              f"custom ability {name} now allowed by default for {who}",
                              "critical" if who == "nonroot" else catalog.info(name).tier, True, who,
                              new_line=new.policy.ability_decls[name].line))
        for who in sorted(bd - nd):
            out.append(Change("dynamic_default", "(all types)", name,
                              f"custom ability {name} no longer allowed by default for {who}", "info", False,
                              base_line=base.policy.ability_decls[name].line))
    return out


def _diff_opaque(base: Model, new: Model) -> list[Change]:
    bt = {o.text: o for o in base.policy.opaque}
    nt = {o.text: o for o in new.policy.opaque}
    out = []
    for text in sorted(set(nt) - set(bt)):
        o = nt[text]
        out.append(Change("unanalyzed_added", "(policy)", o.keyword,
                          f"statement not modelled by privdrift, review by hand: {text}", "unknown", True,
                          new_line=o.line))
    for text in sorted(set(bt) - set(nt)):
        o = bt[text]
        out.append(Change("unanalyzed_removed", "(policy)", o.keyword,
                          f"statement not modelled by privdrift was removed: {text}", "unknown", True,
                          base_line=o.line))
    return out


def _held(g: TypeGrants) -> dict[str, ValueSet]:
    held: dict[str, ValueSet] = {}
    for ab, scopes in g.abilities.items():
        vs = ValueSet()
        for v in scopes.values():
            vs = vs.union(v)
        if not vs.is_empty():
            held[ab] = vs
    return held


_IGNORED_FOR_REACH = {"gain_priv", "settypeid"}


def _escalation(m: Model, t: str, target: str, everyone: set[str]) -> dict[str, ValueSet]:
    """Privileges ``t`` would acquire by becoming ``target``."""
    own = _held(m.get(t))
    out = {}
    for ab, vs in _held(m.get(target)).items():
        if ab in _IGNORED_FOR_REACH or ab in everyone:   # everyone: default-allowed to all types
            continue
        extra = vs.minus(own.get(ab, ValueSet()))
        if not extra.is_empty():
            out[ab] = extra
    return out


def _describe(gained: dict[str, ValueSet]) -> tuple[list[str], str]:
    items, tier = [], "routine"
    for ab, extra in sorted(gained.items()):
        items.append(ab if extra.unbounded else f"{ab}:{extra.render(hexa=ab in ADDRESS_ABILITIES)}")
        t2, _ = _tier_for_ability(ab, extra)
        if TIERS.index(t2) < TIERS.index(tier):
            tier = t2
    return items, tier


def _diff_reach(base: Model, new: Model) -> list[Change]:
    """Escalation paths through settypeid / default_spawn_type chains.

    ``reach_gained``: type A can newly become type B, and with it B's
    privileges that A does not hold itself.  ``reach_widened``: A could
    already become B, but B now holds more than A, so the same path yields
    more (this is the case secpolcompile enforces with gain_priv)."""
    out = []
    paths: dict[int, list[str]] = {}
    everyone = {k for k, v in new.dynamic_defaults.items() if v and "nonroot" in v}
    beveryone = {k for k, v in base.dynamic_defaults.items() if v and "nonroot" in v}
    for t in sorted(new.types):
        nreach = reachable_types(new, t)
        breach = reachable_types(base, t) if t in base.types else {t: [t]}
        for target, path in sorted(nreach.items()):
            if target == t:
                continue
            gained = _escalation(new, t, target, everyone)
            via = " -> ".join(path)
            if target not in breach:
                items, tier = _describe(gained)
                if not items:
                    tier = "elevated"
                extra = f", gaining {', '.join(items)}" if items else ""
                out.append(Change("reach_gained", t, target, f"can now become {target} via {via}{extra}",
                                  tier, True))
                paths[id(out[-1])] = path
                continue
            before = _escalation(base, t, target, beveryone)
            more = {ab: vs.minus(before.get(ab, ValueSet())) for ab, vs in gained.items()}
            more = {ab: vs for ab, vs in more.items() if not vs.is_empty()}
            if more:
                items, tier = _describe(more)
                out.append(Change("reach_widened", t, target,
                                  f"becoming {target} (via {via}) now also yields {', '.join(items)}",
                                  tier, True))
                paths[id(out[-1])] = path
    return _fold_transitive(out, paths)


def _fold_transitive(changes: list[Change], paths: dict[int, list[str]]) -> list[Change]:
    """If A -> B -> X is new only because B -> X is new, report it once on B
    and list A as another type that can now get there."""
    by = {(c.kind, c.type, c.item): c for c in changes}

    def nearer(c: Change) -> Change | None:
        # the reported change closest to the target on c's path, if any
        return next((by[(c.kind, mid, c.item)] for mid in reversed(paths[id(c)][1:-1])
                     if (c.kind, mid, c.item) in by), None)

    keep, also = [], {}
    for c in changes:
        hop, seen = nearer(c), set()
        if hop is None:
            keep.append(c)
            continue
        while (n := nearer(hop)) is not None and id(n) not in seen:
            seen.add(id(hop))
            hop = n
        also.setdefault(id(hop), []).append(c.type)
    for c in keep:
        if id(c) in also:
            c.detail += f"; also reachable from {', '.join(sorted(also[id(c)]))}"
    return keep


def scope_changes(changes: list[Change], new: Model, patterns: list[str] | None) -> list[Change]:
    """Keep changes that concern types matching ``patterns``.

    The diff itself is always computed on the whole policy, because what a
    matching type gains can widen what *other* types reach through it.  Such
    changes are kept: escalation paths into a matching type, and gain_priv
    changes of any type that can become a matching type."""
    if not patterns:
        return changes
    import fnmatch

    def hit(name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in patterns)

    def reaches_match(t: str) -> bool:
        return t in new.types and any(hit(x) for x in reachable_types(new, t) if x != t)

    return [c for c in changes
            if hit(c.type)
            or c.type in ("(all types)", "(policy)")     # default abilities, unmodelled statements
            or (c.kind in ("reach_gained", "reach_widened") and hit(c.item))
            or (c.item == "gain_priv" and reaches_match(c.type))]


def gate(changes: list[Change], fail_on: str) -> list[Change]:
    """Widening changes at or above ``fail_on`` (critical|elevated|any)."""
    levels = {"critical": {"critical", "unknown"},
              "elevated": {"critical", "elevated", "unknown"},
              "any": {"critical", "elevated", "unknown", "routine", "info"}}[fail_on]
    return [c for c in changes if c.widening and c.tier in levels and c.kind != "type_added"]
