"""Command-line entry point.

    privdrift capture --target "ssh -p 2222 root@127.0.0.1" [--boot] [--phases tests.phases] --out run/
    privdrift diff BASELINE [OBSERVED] [--phases run/] [--types 'vsig*'] [--fail-on LEVEL]
                   [--denials report|fail] [--format md|json] [--out FILE] [--github]
    privdrift explain BASELINE [OBSERVED] [--phases run/] [--types ...] [--offline | --llm-url URL | --recorded FILE]
    privdrift accept BASELINE --phases run/ [--types ...] --out NEW_BASELINE

``diff`` takes the observed policy either as a file or as the union of the
per-phase snapshots in ``--phases``.

Exit status: 0 = no blocking change, 1 = blocking privilege widening (or,
with ``--denials fail``, a call the policy refused during a phase),
2 = usage, parse or target error.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .attribute import attribute, load_phases
from .capture import Target, capture, read_phase_file
from .denials import classify
from .diff import diff_models, gate, scope_changes
from .emit import emit_policy
from .model import TypeGrants, build_model, filter_model, reachable_types, union_models
from .policy import PolicyError, parse_policy
from .report import to_annotations, to_json, to_markdown


def _load(path: str):
    p = Path(path)
    return build_model(parse_policy(p.read_text(encoding="utf-8"), str(p)))


def _observed(a: argparse.Namespace):
    phases = load_phases(Path(a.phases)) if a.phases else []
    if a.phases and not phases:
        raise PolicyError(f"no phase snapshots (*/policy.txt) under {a.phases}", 0)
    if getattr(a, "observed", None):
        obs, name = _load(a.observed), Path(a.observed).name
    elif phases:
        obs, name = union_models([p.model for p in phases]), f"{Path(a.phases).name}/ (union of {len(phases)} phases)"
    else:
        raise PolicyError("give an OBSERVED policy file or --phases", 0)
    return obs, name, phases


def _check_types(a: argparse.Namespace, *models) -> str | None:
    """A --types pattern that matches no type would scope the report to
    nothing and let the gate pass.  Treat it as a usage error instead (a typo,
    or quotes the shell kept, as cmd.exe does with 'vsig*')."""
    names = {n for m in models for n in (*m.types, *m.policy.types)}
    for p in a.types or []:
        if not any(fnmatch.fnmatchcase(n, p) for n in names):
            return f"--types {p} matches no security type in the baseline or the observed policy"
    return None


def _analyze(a: argparse.Namespace):
    base = _load(a.base)
    obs, obs_name, phases = _observed(a)
    if err := _check_types(a, base, obs):
        raise ValueError(err)  # callers print it and exit 2
    if phases and all(p.delta for p in phases):
        # enforcing target: snapshots hold only what the baseline refused
        obs = union_models([base, obs])
    changes = scope_changes(diff_models(base, obs), obs, a.types)
    if phases:
        attribute(changes, phases)
    blocking = gate(changes, a.fail_on)
    return base, obs, obs_name, phases, changes, blocking


def _explain(a: argparse.Namespace, base, obs, blocking):
    """Explanations and proven fixes for the blocking changes (never changes the verdict)."""
    from . import explain as ex
    note = lambda s: print(s, file=sys.stderr)
    s = ex.Settings(attempts=a.attempts, max_cost=a.max_cost, notice=note,
                    usage_log=Path(a.usage_log) if a.usage_log else None)
    if a.recorded:
        s.backend, s.recorded = "recorded", ex.load_recording(Path(a.recorded))
        s.model = s.recorded.get("recorded_model", "")
    elif a.offline:
        s.backend = "offline"
    elif a.llm_url:
        s.backend, s.model = "openai", a.model or "local-model"
        s.ask = ex.openai_backend(a.llm_url, s.model, os.environ.get("PRIVDRIFT_LLM_KEY", ""))
    else:
        key = ex.anthropic_key()
        if key:
            s.backend, s.model = "anthropic", a.model or ex.DEFAULT_MODEL
            s.ask = ex.anthropic_backend(s.model, key)
        else:
            note("privdrift: no PRIVDRIFT_ANTHROPIC_KEY or ANTHROPIC_API_KEY set; using offline explanations")
            s.backend = "offline"
    todo = [c for c in blocking if not a.match or a.match in f"{c.type} {c.item} {c.detail}"]
    prover = ex.Prover(base, obs, a.types, a.fail_on, _secpolcompile())
    result = ex.explain(todo, prover, s, blocking)
    if a.record and s.backend in ("anthropic", "openai"):
        ex.save_recording(Path(a.record), result, s.model, s.backend)
        note(f"privdrift: recorded {result['meta']['calls']} model answers in {a.record}")
    return result


def cmd_diff(a: argparse.Namespace) -> int:
    try:
        base, obs, obs_name, phases, changes, blocking = _analyze(a)
        result = _explain(a, base, obs, blocking) if a.explain and blocking else None
    except (OSError, PolicyError, ValueError) as e:
        print(f"privdrift: {e}", file=sys.stderr)
        return 2
    from . import explain as ex
    # unsuccessful calls logged during the phases: those secpolgenerate
    # suggests a rule for were refused by the policy (on an enforcing target,
    # exactly what the baseline is missing); the rest are listed for information
    denied, other = classify([(p.name, p.errors) for p in phases], a.types)
    block_denied = a.denials == "fail"
    bn = Path(a.base).name
    md = to_markdown(changes, blocking, bn, obs_name, a.fail_on, [p.name for p in phases] or None,
                     denied, block_denied, other, _accept_cmd(a),
                     ex.to_markdown(result) if result else "")
    text = (to_json(changes, blocking, bn, obs_name, a.fail_on, denied, block_denied, other,
                    ex.to_json(result) if result else None)
            if a.format == "json" else md)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    elif not a.github:
        sys.stdout.write(text)
    if a.github:
        # GitHub Actions: annotations on stdout, the Markdown report in the job summary
        sys.stdout.write(to_annotations(changes, blocking, a.phases, denied, block_denied))
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as f:
                f.write(md)
    return 1 if blocking or (denied and block_denied) else 0


def cmd_explain(a: argparse.Namespace) -> int:
    try:
        base, obs, obs_name, phases, changes, blocking = _analyze(a)
        result = _explain(a, base, obs, blocking)
    except (OSError, PolicyError, ValueError) as e:
        print(f"privdrift: {e}", file=sys.stderr)
        return 2
    from . import explain as ex
    verdict = "FAIL" if blocking else "PASS"
    if a.format == "json":
        text = json.dumps({"baseline": Path(a.base).name, "observed": obs_name, "fail_on": a.fail_on,
                           "verdict": verdict.lower(), "blocking": len(blocking), **ex.to_json(result)},
                          indent=2) + "\n"
    else:
        text = (f"## privdrift explain: {verdict}, {len(blocking)} blocking change"
                f"{'s' if len(blocking) != 1 else ''} ({Path(a.base).name} -> {obs_name})\n\n")
        text += ex.to_markdown(result, folded=False) if result["explanations"] else "Nothing to explain.\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if blocking else 0


def _accept_cmd(a: argparse.Namespace) -> str:
    """The command that would accept what this diff found into the baseline."""
    args = ["python", "-m", "privdrift", "accept", a.base]
    if getattr(a, "observed", None):
        args.append(a.observed)
    if a.phases:
        args += ["--phases", a.phases]
    if a.types:
        args += ["--types", *a.types]
    args += ["--out", a.base]
    return " ".join(shlex.quote(x.replace("\\", "/")) for x in args)


def cmd_capture(a: argparse.Namespace) -> int:
    try:
        if not a.phases and not a.boot:
            raise ValueError("give --phases, --boot, or both")
        specs = read_phase_file(Path(a.phases)) if a.phases else []
        capture(Target(a.target, a.timeout), specs, Path(a.out), settle=a.settle,
                log=lambda s: print(s, file=sys.stderr), boot=a.boot, wait=a.wait)
    except (OSError, ValueError, RuntimeError) as e:
        print(f"privdrift: {e}", file=sys.stderr)
        return 2
    return 0


def cmd_accept(a: argparse.Namespace) -> int:
    try:
        base = _load(a.base)
        obs, _, phases = _observed(a)
    except (OSError, PolicyError) as e:
        print(f"privdrift: {e}", file=sys.stderr)
        return 2
    if err := _check_types(a, base, obs):
        print(f"privdrift: {err}", file=sys.stderr)
        return 2
    if a.types:
        obs = _accept_scope(base, obs, a.types)
    merged = union_models([base, obs])
    header = (f"Baseline accepted by privdrift: {Path(a.base).name} plus privileges observed in "
              f"{len(phases)} phase(s){' for types ' + ' '.join(a.types) if a.types else ''}.\n"
              "Review the privdrift report before committing this file.")
    Path(a.out).write_text(emit_policy(merged, header), encoding="utf-8")
    print(f"wrote {a.out}", file=sys.stderr)
    return _compile_check(Path(a.out))


def _accept_scope(base, obs, patterns):
    """Observed rules of matching types, plus the gain_priv rules other types
    need to keep switching into a matching type (secpolcompile refuses a
    settypeid that would gain privileges not listed in gain_priv)."""
    keep = filter_model(obs, patterns)
    both = union_models([base, obs])
    for name, g in obs.types.items():
        if name in keep.types or "gain_priv" not in g.abilities:
            continue
        if any(fnmatch.fnmatchcase(x, p) for x in reachable_types(both, name) if x != name for p in patterns):
            t = TypeGrants(name, declared=g.declared, attributes=g.attributes)
            t.abilities["gain_priv"] = g.abilities["gain_priv"]
            keep.types[name] = t
    return keep


def _secpolcompile() -> str | None:
    host = os.environ.get("QNX_HOST")
    if host:
        for n in ("secpolcompile.exe", "secpolcompile"):
            if (Path(host) / "usr" / "bin" / n).exists():
                return str(Path(host) / "usr" / "bin" / n)
    return shutil.which("secpolcompile")


def _compile_check(path: Path) -> int:
    """Run the QNX policy compiler on a baseline privdrift wrote."""
    exe = _secpolcompile()
    if not exe:
        print("privdrift: secpolcompile not found (source qnxsdp-env); the new baseline was not compiled",
              file=sys.stderr)
        return 0
    with tempfile.TemporaryDirectory() as d:
        r = subprocess.run([exe, "-o", str(Path(d) / "secpol.bin"), str(path)], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"privdrift: secpolcompile rejected {path}:\n{r.stdout}{r.stderr}", file=sys.stderr)
        return 2
    print(f"secpolcompile accepted {path}", file=sys.stderr)
    return 0


def _explain_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("explanations (the gate verdict and exit code never depend on these)")
    g.add_argument("--model", help="model name (default claude-haiku-5-5; e.g. claude-sonnet-5-5)")
    g.add_argument("--llm-url", help="OpenAI-compatible server, e.g. http://localhost:11434/v1 "
                                     "(key, if any, from PRIVDRIFT_LLM_KEY)")
    g.add_argument("--offline", action="store_true", help="no model: privdrift's own text and fixes")
    g.add_argument("--recorded", metavar="FILE", help="replay model answers saved with --record")
    g.add_argument("--record", metavar="FILE", help="save the model answers of this run")
    g.add_argument("--match", help="only explain blocking changes whose type, item or detail contain this text")
    g.add_argument("--attempts", type=int, default=3,
                   help="model proposals per change; a rejected fix is sent back with the reason (default 3)")
    g.add_argument("--usage-log", metavar="CSV", help="append one line per model call: tokens and list-price cost")
    g.add_argument("--max-cost", type=float, default=3.00,
                   help="stop calling the model once this many US$ (including the usage log) are spent")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="privdrift",
                                 description="Least-privilege regression gate for QNX 8.0 security policies")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("capture", help="run test phases on a target running secpolgenerate")
    c.add_argument("--target", required=True, help='command prefix that runs a command on the target, e.g. "ssh -p 2222 root@127.0.0.1"')
    c.add_argument("--phases", help="phase file: one 'name: command' per line")
    c.add_argument("--boot", action="store_true",
                   help="first save what the system needed from boot until now, as phase 00-boot")
    c.add_argument("--out", required=True)
    c.add_argument("--settle", type=float, default=2.0, help="seconds to wait after each phase (default 2)")
    c.add_argument("--timeout", type=float, default=120.0)
    c.add_argument("--wait", type=float, default=0.0,
                   help="keep retrying the first connection for this many seconds (target still booting)")
    c.set_defaults(func=cmd_capture)

    d = sub.add_parser("diff", help="compare a baseline policy with what was observed")
    d.add_argument("base")
    d.add_argument("observed", nargs="?")
    d.add_argument("--phases", help="directory written by 'privdrift capture'")
    d.add_argument("--types", nargs="+", help="only compare types matching these glob patterns")
    d.add_argument("--fail-on", choices=["critical", "elevated", "any"], default="elevated")
    d.add_argument("--denials", choices=["report", "fail"], default="report",
                   help="what to do with calls the policy refused during the phases (default: report)")
    d.add_argument("--format", choices=["md", "json"], default="md")
    d.add_argument("--out")
    d.add_argument("--github", action="store_true",
                   help="GitHub Actions: print annotations and append the report to $GITHUB_STEP_SUMMARY")
    d.add_argument("--explain", action="store_true",
                   help="add a plain-language explanation and a privdrift-verified fix for each blocking change")
    _explain_args(d)
    d.set_defaults(func=cmd_diff)

    e = sub.add_parser("explain", help="explain each blocking change and propose a fix that privdrift verifies")
    e.add_argument("base")
    e.add_argument("observed", nargs="?")
    e.add_argument("--phases")
    e.add_argument("--types", nargs="+")
    e.add_argument("--fail-on", choices=["critical", "elevated", "any"], default="elevated")
    e.add_argument("--format", choices=["md", "json"], default="md")
    e.add_argument("--out")
    _explain_args(e)
    e.set_defaults(func=cmd_explain)

    ac = sub.add_parser("accept", help="write baseline + observed privileges as a new baseline policy")
    ac.add_argument("base")
    ac.add_argument("observed", nargs="?")
    ac.add_argument("--phases")
    ac.add_argument("--types", nargs="+")
    ac.add_argument("--out", required=True)
    ac.set_defaults(func=cmd_accept)

    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
