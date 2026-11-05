"""Run test phases on a QNX 8.0 target that runs secpolgenerate, and save
what each phase needed.

For every phase the target is told to forget what it has observed
(``secpolgenerate -C clear used`` / ``-C clear errors``), the phase command
runs, and ``/dev/secpolgenerate/policy`` and ``errors`` are copied back.  The
target can be QEMU or a board; all that is needed is a shell command that
runs a command on it (normally ssh).

With ``boot=True`` a ``00-boot`` snapshot is saved first, before anything
is cleared: everything the system needed from power-on until the capture
started.  That is the snapshot to compare when two image configurations,
rather than two versions of one application, are under review.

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


BOOT_PHASE = "00-boot"


def _save(target: Target, d: Path, command: str, res: subprocess.CompletedProcess | None) -> str:
    pol = target.run("cat /dev/secpolgenerate/policy")
    err = target.run("cat /dev/secpolgenerate/errors")
    if pol.returncode != 0:
        raise RuntimeError(f"{d.name}: reading /dev/secpolgenerate/policy failed: {pol.stderr.strip()}")
    (d / "command.txt").write_text(command + "\n", encoding="utf-8")
    (d / "stdout.txt").write_text(res.stdout if res else "", encoding="utf-8")
    (d / "stderr.txt").write_text(res.stderr if res else "", encoding="utf-8")
    (d / "exit_code").write_text(f"{res.returncode if res else 0}\n", encoding="utf-8")
    (d / "policy.txt").write_text(pol.stdout, encoding="utf-8")
    (d / "errors.txt").write_text(err.stdout, encoding="utf-8")
    return pol.stdout


def _ready(target: Target, wait: float, log) -> None:
    """Check the target runs secpolgenerate, retrying for up to *wait*
    seconds while it boots (CI starts QEMU and captures right away)."""
    deadline = time.time() + wait
    while True:
        try:
            chk = target.run("test -r /dev/secpolgenerate/policy && echo ok")
            if "ok" in chk.stdout:
                return
            reachable = chk.returncode != 255          # ssh exits 255 when it cannot connect
        except subprocess.TimeoutExpired:
            reachable = False
        if reachable or time.time() >= deadline:
            raise RuntimeError("target does not expose /dev/secpolgenerate/policy; "
                               "boot it with secpolgenerate running (mkqnximage --secpol=open)"
                               if reachable else f"target not reachable within {wait:.0f}s")
        log("waiting for the target ...")
        time.sleep(5)


def capture(target: Target, phases: list[PhaseSpec], out: Path, settle: float = 2.0,
            log=print, boot: bool = False, wait: float = 0.0) -> list[Path]:
    _ready(target, wait, log)
    out.mkdir(parents=True, exist_ok=True)
    if any(ph.name == BOOT_PHASE for ph in phases):
        raise ValueError(f"phase name {BOOT_PHASE} is reserved for --boot")
    dirs = []
    if boot:
        d = out / BOOT_PHASE
        d.mkdir(parents=True, exist_ok=True)
        pol = _save(target, d, "(observed from boot until capture started)", None)
        log(f"phase {BOOT_PHASE}: {len(pol.splitlines())} policy lines")
        dirs.append(d)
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
        pol = _save(target, d, ph.command, res)
        log(f"phase {ph.name}: exit {res.returncode}, {elapsed:.1f}s, "
            f"{len(pol.splitlines())} policy lines")
        dirs.append(d)
    return dirs
