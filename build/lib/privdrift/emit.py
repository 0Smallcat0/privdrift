"""Write a model back out as policy text that secpolcompile accepts.

The output is canonical (sorted, one rule per item) rather than a copy of the
input layout; statements the parser kept opaque are reproduced verbatim.
"""
from __future__ import annotations

from .model import MAX_VALUE, Model, ValueSet


def _vals(vs: ValueSet) -> str:
    parts = []
    for lo, hi in vs.intervals:
        if lo == hi:
            parts.append(str(lo))
        elif hi == MAX_VALUE:
            parts.append(f"{lo}-")
        else:
            parts.append(f"{lo}-{hi}")
    parts.extend(sorted(vs.names))
    return ",".join(parts)


def _entry(ab: str, vs: ValueSet) -> str:
    return ab if vs.unbounded else f"{ab}:{_vals(vs)}"


def emit_policy(model: Model, header: str = "") -> str:
    pol = model.policy
    out: list[str] = []
    if header:
        out.extend(f"# {l}" if l else "#" for l in header.splitlines())
        out.append("")
    for a in sorted(pol.attributes):
        out.append(f"attribute {a};")
    for r in sorted(pol.ranges):
        out.append(f"range {r};")
    for c, perms in sorted(pol.classes.items()):
        out.append(f"class {c} {{ {' '.join(perms)} }};")
    declared = {n for n, g in model.types.items() if g.declared} | set(pol.types)
    # every type a rule mentions must be declared
    for g in model.types.values():
        for scopes_ab in ("settypeid", "channel_connect"):
            for vs in g.abilities.get(scopes_ab, {}).values():
                declared |= set(vs.names)
        declared |= {t for _, t in g.derives} | g.spawn_types
        declared |= {o for o, _, _ in g.connect_rules if o != "self"}
        declared |= {c for _, _, c in g.attach if c}
    declared -= pol.attributes
    for t in sorted(declared):
        attrs = pol.types.get(t) or (model.types[t].attributes if t in model.types else ())
        out.append(f"type {t}{''.join(', ' + a for a in attrs)};")
    out.append("")
    for name in sorted(model.dynamic_defaults):
        allow = model.dynamic_defaults[name]
        out.append(f"ability {name} allow {{ {' '.join(allow)} }};" if allow else f"ability {name};")
    out.append("")
    for t in sorted(model.types):
        g = model.types[t]
        body: list[str] = []
        groups: dict[tuple[str, frozenset], list[str]] = {}
        for ab in sorted(g.abilities):
            nr = g.abilities[ab].get("nonroot", ValueSet())
            # The root block repeats what the nonroot block already grants to
            # root.  procnto does not need it, but secpolgenerate running on top
            # of a policy (--secpol=develop) reports a root use granted only by a
            # nonroot block as a missing rule (seen on QNX 8.0, 2026-11-05).
            rt = g.abilities[ab].get("root", ValueSet())
            fl = frozenset(g.flags.get(ab, set()))
            if not nr.is_empty():
                groups.setdefault(("nonroot", fl), []).append(_entry(ab, nr))
            if not rt.is_empty():
                groups.setdefault(("root", fl), []).append(_entry(ab, rt))
        for (scope, fl), entries in sorted(groups.items(), key=lambda kv: (kv[0][0] != "nonroot", sorted(kv[0][1]))):
            mods = (["nonroot"] if scope == "nonroot" else []) + sorted(
                {"unlock": "unlock", "noinherit": "noinherit"}[f] for f in fl)
            lines = "\n".join(f"    {e}" for e in mods + entries)
            body.append(f"allow {t} self:ability {{\n{lines}\n}};")
        if g.denied:
            body.append(f"allow {t} self:ability {{ {' '.join('-' + d for d in sorted(g.denied))} }};")
        for ftype, path, chan in sorted(g.attach):
            p = f"{ftype}:{path}" if ftype else path
            body.append(f"allow_attach {t} {p}{' ' + chan if chan else ''};")
        for p in sorted(g.links):
            body.append(f"allow_link {t} {p};")
        for n, target in sorted(g.derives):
            body.append(f"derive_type {t} {n} {target};")
        for o, c, perm in sorted(g.connect_rules):
            body.append(f"allow {t} {o}:{c} {perm};".replace(" ;", ";"))
        for s in sorted(g.spawn_types):
            body.append(f"default_spawn_type {t} {s};")
        if body:
            out.append(f"# --- {t}")
            out.extend(body)
            out.append("")
    for o in pol.opaque:
        out.append(o.text.replace(" ;", ";"))
    return "\n".join(out).rstrip() + "\n"
