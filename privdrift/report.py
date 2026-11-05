"""Render a privilege diff as Markdown (PR comment / CI summary) or JSON."""
from __future__ import annotations

import json
from collections import Counter

from .diff import Change, TIERS

_BADGE = {"critical": "CRITICAL", "elevated": "elevated", "unknown": "UNANALYZED",
          "routine": "routine", "info": "info"}


def _loc(c: Change, base_name: str, new_name: str) -> str:
    if c.source:
        return f"`{c.source}`"
    if c.new_line:
        return f"`{new_name}:{c.new_line}`"
    if c.base_line:
        return f"`{base_name}:{c.base_line}`"
    return ""


def to_markdown(changes: list[Change], blocking: list[Change], base_name: str, new_name: str,
                fail_on: str, phases: list[str] | None = None, denied: list | None = None,
                denials_block: bool = False) -> str:
    denied = denied or []
    widen = [c for c in changes if c.widening and c.kind != "type_added"]
    shrink = [c for c in changes if not c.widening and c.kind not in ("type_removed", "ability_default")]
    notes = [c for c in changes if c.kind == "ability_default"]
    new_types = [c.type for c in changes if c.kind == "type_added"]
    counts = Counter(c.tier for c in widen)
    verdict = "FAIL" if blocking or (denied and denials_block) else "PASS"
    lines = [f"## privdrift: {verdict}", ""]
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
        lines.append(f"- Refused by the kernel during the run: {len(denied)}")
    lines.append("")
    if widen:
        lines.append("### Gained privileges")
        lines.append("")
        lines.append("| | Type | Change | Needed by phase | Source |")
        lines.append("|---|---|---|---|---|")
        for c in widen:
            ph = ", ".join(f"`{p}`" for p in c.phases) if c.phases else ("(not seen in any phase)" if phases else "")
            lines.append(f"| {_BADGE[c.tier]} | `{c.type}` | {_esc(c.detail)} | {ph} | {_loc(c, base_name, new_name)} |")
        lines.append("")
    if denied:
        lines.append("### Refused by the kernel during the run")
        lines.append("")
        lines.append("| Phase | Type | Process | Refused |")
        lines.append("|---|---|---|---|")
        for ph, d in denied:
            lines.append(f"| `{ph}` | `{d.type}` | {_esc(d.process)} | {_esc(d.what)} |")
        lines.append("")
    if shrink:
        lines.append("<details><summary>Privileges in the baseline that this run did not use "
                     f"({len(shrink)})</summary>")
        lines.append("")
        lines.append("Not exercising a privilege in one run does not prove it is unnecessary.")
        lines.append("")
        for c in shrink:
            lines.append(f"- `{c.type}`: {_esc(c.detail)} {_loc(c, base_name, new_name)}")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if notes:
        lines.append("<details><summary>No-effect changes " f"({len(notes)})</summary>")
        lines.append("")
        for c in notes:
            lines.append(f"- `{c.type}`: {_esc(c.detail)}")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if blocking:
        lines.append(f"**{len(blocking)} change(s) block the merge.** Either remove the need for the "
                     "privilege, or review it and commit the updated baseline policy.")
    elif denied and denials_block:
        lines.append(f"**{len(denied)} kernel refusal(s) block the merge:** the tests needed privileges "
                     "the baseline does not grant.")
    else:
        lines.append("No blocking privilege changes.")
    return "\n".join(lines) + "\n"


def _esc(s: str) -> str:
    return s.replace("|", "\\|")


def to_json(changes: list[Change], blocking: list[Change], base_name: str, new_name: str,
            fail_on: str, denied: list | None = None, denials_block: bool = False) -> str:
    return json.dumps({
        "baseline": base_name, "observed": new_name, "fail_on": fail_on,
        "verdict": "fail" if blocking or (denied and denials_block) else "pass",
        "blocking": [c.as_dict() for c in blocking],
        "changes": [c.as_dict() for c in changes],
        "denied": [dict(phase=ph, **d.as_dict()) for ph, d in (denied or [])],
    }, indent=2) + "\n"
