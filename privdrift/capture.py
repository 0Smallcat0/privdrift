"""Run test phases on a QNX 8.0 target that runs secpolgenerate, and save
what each phase needed.

For every phase the target is told to forget what it has observed
(``secpolgenerate -C clear used`` / ``-C clear errors``), the phase command
runs, and ``/dev/secpolgenerate/policy`` and ``errors`` are copied back.  The
target can be QEMU or a board; all that is needed is a shell command that
runs a command on it (normally ssh).

Phase file format (one phase per line, ``#`` comments)::

    01-start: on -T vsigd_t -u 120:120 /system/bin/vsigd-v1 </dev/null >/dev/null 2>&1 & waitfor /dev/vsig 5
    02-read:  on -T vsig_dash_t -u 121:121 /system/bin/vsig-dash 3
"""
from __future__ import annotations

import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class PhaseSpec:
    name: str
    command: str


def read_phase_file(path: Path) -> list[PhaseSpec]:
    phases = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, cmd = line.partition(":")
        if not sep or not name.strip() or not cmd.strip():
            raise ValueError(f"{path}: bad phase line: {raw!r}")
        if any(c in name for c in "/\\ "):
            raise ValueError(f"{path}: phase name must not contain spaces or slashes: {name!r}")
        phases.append(PhaseSpec(name.strip(), cmd.strip()))
    return phases


class Target:
    def __init__(self, remote: str, timeout: float = 120.0):
        self.prefix = shlex.split(remote, posix=True)
        self.timeout = timeout

    def run(self, command: str) -> subprocess.CompletedProcess:
        return subprocess.run(self.prefix + [command], capture_output=True, text=True,
                              timeout=self.timeout, encoding="utf-8", errors="replace")


def capture(target: Target, phases: list[PhaseSpec], out: Path, settle: float = 2.0,
            log=print) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    chk = target.run("test -r /dev/secpolgenerate/policy && echo ok")
    if "ok" not in chk.stdout:
        raise RuntimeError("target does not expose /dev/secpolgenerate/policy; "
                           "boot it with secpolgenerate running (mkqnximage --secpol=open)")
    dirs = []
    for ph in phases:
        d = out / ph.name
        d.mkdir(parents=True, exist_ok=True)
        clear = target.run("secpolgenerate -C clear used && secpolgenerate -C clear errors")
        if clear.returncode != 0:
            raise RuntimeError(f"phase {ph.name}: clearing secpolgenerate failed: {clear.stderr.strip()}")
        t0 = time.time()
        res = target.run(ph.command)
        elapsed = time.time() - t0
        time.sleep(settle)   # let trace events reach secpolgenerate
        pol = target.run("cat /dev/secpolgenerate/policy")
        err = target.run("cat /dev/secpolgenerate/errors")
        (d / "command.txt").write_text(ph.command + "\n", encoding="utf-8")
        (d / "stdout.txt").write_text(res.stdout, encoding="utf-8")
        (d / "stderr.txt").write_text(res.stderr, encoding="utf-8")
        (d / "exit_code").write_text(f"{res.returncode}\n", encoding="utf-8")
        (d / "policy.txt").write_text(pol.stdout, encoding="utf-8")
        (d / "errors.txt").write_text(err.stdout, encoding="utf-8")
        log(f"phase {ph.name}: exit {res.returncode}, {elapsed:.1f}s, "
            f"{len(pol.stdout.splitlines())} policy lines")
        dirs.append(d)
    return dirs
