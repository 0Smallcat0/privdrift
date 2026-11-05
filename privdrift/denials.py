"""Parse the denials secpolgenerate writes to /dev/secpolgenerate/errors.

On a target whose types are restricted to a policy (``mkqnximage
--secpol=develop``), every privilege the policy lacks is refused by the kernel
and logged as a line such as::

    2026-11-05 06:39:32 vsigd-v2 (pid:1490966 type:vsigd_t) failed to use ability mem_phys:4275044352-4275048447 as non-root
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
