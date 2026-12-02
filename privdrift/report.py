"""Render a privilege diff as Markdown (PR comment / CI summary), JSON, or
GitHub Actions annotations."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import PurePosixPath

from .diff import Change, TIERS

_BADGE = {"critical": "CRITICAL", "elevated": "elevated", "unknown": "UNANALYZED",
          "routine": "routine", "info": "info"}

# Hidden marker so a CI job can find and update its own earlier PR comment.
MARKER = "<!-- privdrift-report -->"


def _loc(c: Change, base_name: str, new_name: str) -> str:
    if c.source:
        return f"`{c.source}`"
    if c.new_line:
        return f"`{new_name}:{c.new_line}`"
    if c.base_line:
        return f"`{base_name}:{c.base_line}`"
    return ""


def _esc(s: str) -> str:
    return s.replace("|", "\\|")


def _change_table(rows: list[Change], base_name: str, new_name: str, phases: list[str] | None) -> list[str]:
    out = ["| | Type | Change | Needed by phase | Source |", "|---|---|---|---|---|"]
    for c in rows:
        ph = ", ".join(f"`{p}`" for p in c.phases) if c.phases else ("(not seen in any phase)" if phases else "")
        out.append(f"| {_BADGE[c.tier]} | `{c.type}` | {_esc(c.detail)} | {ph} | {_loc(c, base_name, new_name)} |")
    return out


def _calls_table(calls: list, head: str) -> list[str]:
    """Unsuccessful calls, one row per distinct (type, process, call), with
    the phases that logged it and how often."""
    n: Counter = Counter()
    where: dict[tuple, list[str]] = {}
    for ph, d in calls:
        k = (d.type, d.process, d.what)
        n[k] += 1 if d.when else 0           # a refusal known only from its suggested rule
        if ph not in where.setdefault(k, []):
            where[k].append(ph)
    out = [f"| Type | Process | {head} | Phases | Log lines |", "|---|---|---|---|---|"]
    for (t, proc, what), k in n.items():
        ph = ", ".join(f"`{p}`" for p in where[(t, proc, what)])
        out.append(f"| `{t}` | {_esc(proc)} | {_esc(what)} | {ph} | {k} |")
    return out


def _distinct(calls: list) -> int:
    return len({(d.type, d.process, d.what) for _, d in calls})


def to_markdown(changes: list[Change], blocking: list[Change], base_name: str, new_name: str,
                fail_on: str, phases: list[str] | None = None, denied: list | None = None,
                denials_block: bool = False, other_failures: list | None = None,
                accept_cmd: str = "", explain_md: str = "") -> str:
    denied = denied or []
    other_failures = other_failures or []
    widen = [c for c in changes if c.widening and c.kind != "type_added"]
    bl = {id(c) for c in blocking}
    nonblocking = [c for c in widen if id(c) not in bl]
    shrink = [c for c in changes if not c.widening and c.kind not in ("type_removed", "ability_default")]
    notes = [c for c in changes if c.kind == "ability_default"]
    new_types = [c.type for c in changes if c.kind == "type_added"]
    counts = Counter(c.tier for c in widen)
    fail = bool(blocking or (denied and denials_block))
    reasons = []
    if blocking:
        reasons.append(f"{len(blocking)} privilege change{'s block' if len(blocking) != 1 else ' blocks'} the merge")
    if denied and denials_block:
        reasons.append(f"{_distinct(denied)} call{'s' if _distinct(denied) != 1 else ''} refused by the policy")
    lines = [MARKER, f"## privdrift: {'FAIL' if fail else 'PASS'}" + (f": {', '.join(reasons)}" if reasons else ""), ""]
    lines.append(f"Baseline `{base_name}` vs observed `{new_name}`; gate fails on widening at "
                 f"`{fail_on}` or above.")
    lines.append("")
    summary = ", ".join(f"{counts[t]} {t}" for t in TIERS if counts.get(t))
    lines.append(f"- Privileges gained: {len(widen)}" + (f" ({summary})" if summary else ""))
    lines.append(f"- Privileges no longer exercised: {len(shrink)}")
    if new_types:
        lines.append(f"- New security types: {', '.join(f'`{t}`' for t in new_types)}")
    if phases:
        lines.append(f"- Test phases observed: {', '.join(f'`{p}`' for p in phases)}")
    if denied:
        lines.append(f"- Refused by the policy during the run: {_distinct(denied)}")
    if other_failures:
        lines.append(f"- Other unsuccessful calls logged by secpolgenerate: {_distinct(other_failures)} "
                     "(no rule suggested; see below)")
    lines.append("")
    if blocking:
        lines += ["### Blocking changes", ""] + _change_table(blocking, base_name, new_name, phases) + [""]
        if explain_md:
            lines += [explain_md]
    if denied:
        lines += ["### Refused by the policy during the run", "",
                  "secpolgenerate suggested a rule for each of these, so the baseline policy is what refused them.",
                  ""] + _calls_table(denied, "Refused") + [""]
    if nonblocking:
        title = "Gained privileges" if not blocking else "Other gained privileges"
        lines += [f"<details><summary>{title}, below the gate level ({len(nonblocking)})</summary>", ""]
        lines += _change_table(nonblocking, base_name, new_name, phases) + ["", "</details>", ""]
    if shrink:
        lines += ["<details><summary>Privileges in the baseline that this run did not use "
                  f"({len(shrink)})</summary>", "",
                  "Not exercising a privilege in one run does not prove it is unnecessary.", ""]
        lines += [f"- `{c.type}`: {_esc(c.detail)} {_loc(c, base_name, new_name)}" for c in shrink]
        lines += ["", "</details>", ""]
    if other_failures:
        lines += [f"<details><summary>Other unsuccessful calls ({_distinct(other_failures)})</summary>", "",
                  "secpolgenerate suggested no rule for these, so a policy change would not fix them. "
                  "They are listed so a new failure is not missed.", ""]
        lines += _calls_table(other_failures, "Failed to") + ["", "</details>", ""]
    if notes:
        lines += [f"<details><summary>No-effect changes ({len(notes)})</summary>", ""]
        lines += [f"- `{c.type}`: {_esc(c.detail)}" for c in notes]
        lines += ["", "</details>", ""]
    if blocking:
        lines.append("Remove the need for these privileges, or review them and update the baseline"
                     + (":" if accept_cmd else "."))
    elif denied and denials_block:
        lines.append("The tests needed privileges the baseline does not grant; review them and update the baseline"
                     + (":" if accept_cmd else "."))
    else:
        lines.append("No blocking privilege changes.")
    if accept_cmd and fail:
        lines += ["", "```", accept_cmd, "```"]
    return "\n".join(lines) + "\n"


def to_json(changes: list[Change], blocking: list[Change], base_name: str, new_name: str,
            fail_on: str, denied: list | None = None, denials_block: bool = False,
            other_failures: list | None = None, explanations: dict | None = None) -> str:
    extra = ({"explanation_meta": explanations["meta"], "explanations": explanations["explanations"]}
             if explanations is not None else {})
    return json.dumps({
        "baseline": base_name, "observed": new_name, "fail_on": fail_on,
        "verdict": "fail" if blocking or (denied and denials_block) else "pass",
        "blocking": [c.as_dict() for c in blocking],
        "changes": [c.as_dict() for c in changes],
        "denied": [dict(phase=ph, **d.as_dict()) for ph, d in (denied or [])],
        "other_failures": [dict(phase=ph, **d.as_dict()) for ph, d in (other_failures or [])],
        **extra,
    }, indent=2) + "\n"


def _data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _prop(s: str) -> str:
    return _data(s).replace(":", "%3A").replace(",", "%2C")


def to_annotations(changes: list[Change], blocking: list[Change], phases_dir: str | None,
                   denied: list | None = None, denials_block: bool = False) -> str:
    """GitHub Actions workflow commands: one annotation per gained privilege
    (error if it blocks, warning otherwise), placed on the line of the
    captured snapshot that shows it when the captures are in the repository."""
    out = []
    bl = {id(c) for c in blocking}
    for c in changes:
        if not c.widening or c.kind == "type_added":
            continue
        level = "error" if id(c) in bl else "warning"
        props = [f"title={_prop(f'privdrift {_BADGE[c.tier]}: {c.type}')}"]
        if c.source and phases_dir:
            rel, _, line = c.source.rpartition(":")
            props.insert(0, f"file={_prop(str(PurePosixPath(phases_dir.replace(chr(92), '/')) / rel))}")
            props.insert(1, f"line={line}")
        out.append(f"::{level} {','.join(props)}::{_data(c.detail)}")
    level = "error" if denials_block else "warning"
    for ph, t, proc, what in sorted({(ph, d.type, d.process, d.what) for ph, d in (denied or [])}):
        msg = f"phase {ph}: {proc} ({t}) was refused: {what}"
        out.append(f"::{level} title={_prop('privdrift: refused by the policy')}::{_data(msg)}")
    return "\n".join(out) + ("\n" if out else "")
