"""Run jobs of a GitHub Actions workflow on this machine, as a runner would.

    python ci/run_local.py .github/workflows/privdrift.yml capture gate \\
        --env PHASES=demo/vsig/phases-v1.txt --out run/ci-v1

Each job runs in a fresh copy of the working tree (what actions/checkout
gives), its `run:` steps in bash with the variables a step sees on GitHub
(CI, GITHUB_ACTIONS, GITHUB_WORKSPACE, GITHUB_STEP_SUMMARY, GITHUB_OUTPUT,
GITHUB_EVENT_NAME, GITHUB_REPOSITORY, RUNNER_TEMP).  checkout, setup-python
and upload/download-artifact are emulated (artifacts pass through
OUT/artifacts/); other `uses:` steps are skipped and say so.  `if:` supports
success(), failure(), always(), cancelled(), github.*, env.*, ==, !=, &&, ||,
! and parentheses.  `--env` plays the runner's environment but also wins over
env set in the workflow, so one file can be run with other settings.

Written to OUT/<job>/: log.txt (every step's output; the workspace and home
directory are shown as $GITHUB_WORKSPACE and ~), summary.md (the job
summary), annotations.txt (::error / ::warning lines).  Exit status 1 if a
job failed, as the pull request check would.  Needs PyYAML.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

MARK = ".run_local"          # identifies workspaces this script created (and may clear)


# ---------------------------------------------------------------- expressions

_TOKEN = re.compile(r"(\|\||&&|==|!=|!|\(|\))|'((?:[^']|'')*)'|(\d+)|([A-Za-z_][\w.\-]*)(\(\))?")


def evaluate(expr: str, lookup, functions) -> object:
    """Evaluate the subset of the GitHub expression language used in `if:`."""
    toks, pos = [], 0
    while True:
        pos = re.compile(r"\s*").match(expr, pos).end()
        if pos == len(expr):
            break
        m = _TOKEN.match(expr, pos)
        if not m:
            raise ValueError(f"cannot parse expression: {expr!r}")
        op, s, num, name, call = m.groups()
        toks.append(("op", op) if op else ("val", s.replace("''", "'")) if s is not None
                    else ("val", int(num)) if num else ("call", name) if call else ("name", name))
        pos = m.end()
    i = 0

    def peek():
        return toks[i] if i < len(toks) else ("end", None)

    def take(kind, value=None):
        nonlocal i
        t = peek()
        if t[0] != kind or (value is not None and t[1] != value):
            raise ValueError(f"unexpected {t[1]!r} in {expr!r}")
        i += 1
        return t[1]

    def primary():
        kind, v = peek()
        if (kind, v) == ("op", "("):
            take("op", "(")
            r = disj()
            take("op", ")")
            return r
        if (kind, v) == ("op", "!"):
            take("op", "!")
            return not truthy(primary())
        if kind == "val":
            return take("val")
        if kind == "call":
            take("call")
            if v not in functions:
                raise ValueError(f"unsupported function {v}()")
            return functions[v]()
        if kind == "name":
            take("name")
            literals = {"true": True, "false": False, "null": None}
            return literals[v] if v in literals else lookup(v)
        raise ValueError(f"unexpected end of {expr!r}")

    def comparison():
        left = primary()
        if peek() in (("op", "=="), ("op", "!=")):
            op = take("op")
            right = primary()
            same = (str(left).lower() == str(right).lower()) if isinstance(left, str) or isinstance(right, str) \
                else left == right
            return same if op == "==" else not same
        return left

    def conj():
        left = comparison()
        while peek() == ("op", "&&"):
            take("op", "&&")
            right = comparison()
            left = right if truthy(left) else left
        return left

    def disj():
        left = conj()
        while peek() == ("op", "||"):
            take("op", "||")
            right = conj()
            left = left if truthy(left) else right
        return left

    r = disj()
    if i != len(toks):
        raise ValueError(f"trailing tokens in {expr!r}")
    return r


def truthy(v) -> bool:
    return v not in (None, False, 0, "")


def _strip_braces(s: str) -> str:
    s = s.strip()
    return s[3:-2].strip() if s.startswith("${{") and s.endswith("}}") else s


# ---------------------------------------------------------------- runner

class Job:
    def __init__(self, name, spec, wf, a, repo, artifacts):
        self.name, self.spec, self.wf, self.a = name, spec, wf, a
        self.repo, self.artifacts = repo, artifacts
        self.failed = False
        self.out = Path(a.out) / name
        self.ws = Path(a.work) / name
        self.annotations: list[str] = []
        self.log: list[str] = []

    # contexts
    def lookup(self, path: str, env: dict) -> object:
        head, _, rest = path.partition(".")
        if head == "env":
            return env.get(rest, "")
        if head == "github":
            gh = {"event_name": self.a.event, "workspace": str(self.ws), "repository": self.a.repo,
                  "token": "", "job": self.name, "ref": "", "sha": ""}
            if rest in gh:
                return gh[rest]
            if rest == "event.pull_request.number":
                return self.a.pr or ""
        print(f"run_local: {path} is not available locally; using ''", file=sys.stderr)
        return ""

    def expand(self, text: str, env: dict) -> str:
        return re.sub(r"\$\{\{(.*?)\}\}", lambda m: str(evaluate(m.group(1), lambda p: self.lookup(p, env),
                                                                 self.functions) or ""), text)

    @property
    def functions(self):
        return {"success": lambda: not self.failed, "failure": lambda: self.failed,
                "always": lambda: True, "cancelled": lambda: False}

    def say(self, text: str) -> None:
        print(text, flush=True)
        self.log.append(text)

    def run(self) -> bool:
        if self.ws.exists():
            if not (self.ws / MARK).exists():
                sys.exit(f"run_local: {self.ws} exists and was not created by run_local; choose another --work")
            shutil.rmtree(self.ws)
        self.ws.mkdir(parents=True)
        (self.ws / MARK).write_text("workspace created by ci/run_local.py\n", encoding="utf-8")
        self.out.mkdir(parents=True, exist_ok=True)
        temp = Path(tempfile.mkdtemp(prefix=f"runner-{self.name}-", dir=self.a.work))
        summary = self.out / "summary.md"
        summary.write_text("", encoding="utf-8")
        base = dict(os.environ)
        base.update({"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(self.ws),
                     "GITHUB_EVENT_NAME": self.a.event, "GITHUB_REPOSITORY": self.a.repo,
                     "GITHUB_JOB": self.name, "GITHUB_STEP_SUMMARY": str(summary),
                     "GITHUB_OUTPUT": str(temp / "output"), "RUNNER_TEMP": str(temp)})
        for k, v in {**(self.wf.get("env") or {}), **(self.spec.get("env") or {})}.items():
            base[k] = self.expand(str(v), base)
        base.update(self.a.env)
        self.say(f"=== job {self.name} (workspace $GITHUB_WORKSPACE, event {self.a.event})")
        for n, step in enumerate(self.spec.get("steps") or [], 1):
            label = step.get("name") or step.get("uses") or (step.get("run") or "").splitlines()[0]
            env = dict(base)
            for k, v in (step.get("env") or {}).items():
                env[k] = self.expand(str(v), env)
            env.update(self.a.env)
            cond = _strip_braces(str(step.get("if", "success()")))
            if "success()" not in cond and "failure()" not in cond and "always()" not in cond \
                    and "cancelled()" not in cond:
                cond = f"success() && ({cond})"
            if not truthy(evaluate(cond, lambda p: self.lookup(p, env), self.functions)):
                self.say(f"--- step {n}: {label}: skipped (if: {step.get('if', 'success()')})")
                continue
            if "uses" in step:
                ok = self.uses(n, label, step)
            else:
                ok = self.shell(n, label, step, env, temp)
            if not ok and not step.get("continue-on-error"):
                self.failed = True
        result = "failure" if self.failed else "success"
        self.say(f"=== job {self.name}: {result}")
        self.save()
        return not self.failed

    def shell(self, n, label, step, env, temp) -> bool:
        script = temp / f"step-{n}.sh"
        script.write_text(self.expand(step["run"], env), encoding="utf-8", newline="\n")
        cwd = self.ws / step.get("working-directory", ".")
        self.say(f"--- step {n}: {label}")
        p = subprocess.Popen([self.a.shell, "--noprofile", "--norc", "-eo", "pipefail", script.as_posix()],
                             cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
        for line in p.stdout:
            line = line.rstrip("\r\n")
            self.say(line)
            if re.match(r"::(error|warning|notice)\b", line):
                self.annotations.append(line)
        code = p.wait()
        self.say(f"--- step {n}: exit {code}")
        return code == 0

    def uses(self, n, label, step) -> bool:
        action = step["uses"].split("@")[0]
        w = step.get("with") or {}
        self.say(f"--- step {n}: {label}")
        if action == "actions/checkout":
            files = subprocess.run(["git", "-C", str(self.repo), "ls-files", "-z", "--cached", "--others",
                                    "--exclude-standard"], capture_output=True, check=True).stdout
            count = 0
            for rel in filter(None, files.decode("utf-8").split("\0")):
                src = self.repo / rel
                if src.is_file():
                    dst = self.ws / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    count += 1
            self.say(f"checked out the working tree: {count} files")
            return True
        if action == "actions/setup-python":
            self.say(f"python from PATH (asked for {w.get('python-version', 'any')})")
            return True
        if action == "actions/upload-artifact":
            src, dst = self.ws / w["path"], self.artifacts / w["name"]
            if dst.exists():
                shutil.rmtree(dst)
            if not src.exists():
                self.say(f"warning: no files found at {w['path']}; artifact {w['name']} not uploaded")
                return True
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                dst.mkdir(parents=True)
                shutil.copy2(src, dst)
            self.say(f"uploaded {w['path']} as artifact {w['name']}")
            return True
        if action == "actions/download-artifact":
            src = self.artifacts / w["name"]
            if not src.exists():
                self.say(f"error: artifact {w['name']} not found")
                return False
            shutil.copytree(src, self.ws / w.get("path", "."), dirs_exist_ok=True)
            self.say(f"downloaded artifact {w['name']} to {w.get('path', '.')}")
            return True
        self.say(f"{step['uses']} is not emulated; skipped")
        return True

    def save(self) -> None:
        text = "\n".join(self.log) + "\n"
        for path, shown in ((self.ws, "$GITHUB_WORKSPACE"), (Path.home(), "~")):
            for form in _forms(path):
                text = text.replace(form, shown)
        (self.out / "log.txt").write_text(text, encoding="utf-8")
        (self.out / "annotations.txt").write_text("".join(l + "\n" for l in self.annotations), encoding="utf-8")


def _forms(p: Path) -> list[str]:
    """The ways a path can appear in output on this host (Windows, MSYS, WSL)."""
    s = str(p.resolve())
    forms = {s, Path(s).as_posix()}
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", s)
    if m:
        rest = m.group(2).replace("\\", "/")
        forms |= {f"/{m.group(1).lower()}/{rest}", f"/mnt/{m.group(1).lower()}/{rest}"}
    return sorted(forms, key=len, reverse=True)


def _default_shell() -> str:
    if os.name == "nt":       # Git for Windows' bash, not WSL's bash.exe in System32
        git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
        if git_bash.exists():
            return str(git_bash)
    return shutil.which("bash") or "bash"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("workflow")
    ap.add_argument("jobs", nargs="*", help="jobs to run, in order (default: all, in file order)")
    ap.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
    ap.add_argument("--out", required=True, help="where logs, job summaries and artifacts are written")
    ap.add_argument("--work", help="where job workspaces are created (default: a new temporary directory)")
    ap.add_argument("--event", default="workflow_dispatch", help="github.event_name (default workflow_dispatch)")
    ap.add_argument("--pr", help="github.event.pull_request.number")
    ap.add_argument("--repo", default="", help="GITHUB_REPOSITORY (default local/<directory name>)")
    ap.add_argument("--shell", default=_default_shell())
    a = ap.parse_args(argv)
    bad = [e for e in a.env if "=" not in e]
    if bad:
        ap.error(f"--env takes NAME=VALUE, not {bad}")
    a.env = dict(e.split("=", 1) for e in a.env)

    wf_path = Path(a.workflow).resolve()
    repo = Path(subprocess.run(["git", "-C", str(wf_path.parent), "rev-parse", "--show-toplevel"],
                               capture_output=True, text=True, check=True).stdout.strip())
    a.repo = a.repo or f"local/{repo.name}"
    a.work = a.work or tempfile.mkdtemp(prefix="run_local-")
    Path(a.work).mkdir(parents=True, exist_ok=True)
    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    jobs = wf.get("jobs") or {}
    names = a.jobs or list(jobs)
    unknown = [n for n in names if n not in jobs]
    if unknown:
        ap.error(f"no such job in {a.workflow}: {', '.join(unknown)}")
    artifacts = Path(a.out) / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)

    results = {}
    for name in names:
        spec = jobs[name]
        needs = spec.get("needs") or []
        needs = [needs] if isinstance(needs, str) else needs
        if any(results.get(d) != "success" for d in needs if d in results):
            results[name] = "skipped"
            print(f"=== job {name}: skipped (a job it needs did not succeed)")
            continue
        results[name] = "success" if Job(name, spec, wf, a, repo, artifacts).run() else "failure"
    print("\n".join(f"{n}: {r}" for n, r in results.items()))
    return 1 if "failure" in results.values() else 0


if __name__ == "__main__":
    raise SystemExit(main())
