"""The README's no-QNX quick start, run command by command.

Each command is taken from the README's sh block; the comment above it states
the verdict and exit status it must give.  The commands run in a copy of
demo/ and evidence/ so `accept` does not write into the working tree.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT

SECTION = "## Try it in one minute, without QNX"


def quickstart_steps():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert SECTION in text, "README lost its quick-start section"
    section = text.split(SECTION, 1)[1]
    block = re.search(r"```sh\n(.*?)```", section, re.S).group(1)
    # A comment states the verdict of the last command in the group below it;
    # earlier commands of the group (accept) must exit 0.
    steps, group, expect = [], [], None

    def close():
        for i, (line, args) in enumerate(group):
            steps.append((line, args, expect if i == len(group) - 1 else None))
        group.clear()

    for line in block.splitlines():
        line = line.strip()
        if line.startswith("#"):
            close()
            m = re.search(r"(PASS|FAIL), exit (\d)", line)
            expect = (m.group(1), int(m.group(2))) if m else None
        elif line:
            cmd = shlex.split(line, comments=True)
            if cmd[:3] == ["python", "-m", "pip"]:
                continue  # installation is checked by the tests workflow
            assert cmd[0] == "privdrift", line
            group.append((line, cmd[1:]))
    close()
    return steps


STEPS = quickstart_steps()


def test_quickstart_has_every_step():
    # PASS v1, FAIL v2, FAIL cryptodev, accept, PASS after accept
    assert [s[2] for s in STEPS] == [("PASS", 0), ("FAIL", 1), ("FAIL", 1), None, ("PASS", 0)]


@pytest.fixture(scope="module")
def workdir(tmp_path_factory):
    d = tmp_path_factory.mktemp("quickstart")
    shutil.copytree(ROOT / "demo", d / "demo", ignore=shutil.ignore_patterns("build"))
    shutil.copytree(ROOT / "evidence", d / "evidence")
    return d


def test_quickstart_runs_as_written(workdir):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    for line, args, expect in STEPS:
        r = subprocess.run([sys.executable, "-m", "privdrift", *args], cwd=workdir,
                           capture_output=True, text=True, env=env)
        want = expect[1] if expect else 0
        assert r.returncode == want, f"{line}\nexit {r.returncode}\n{r.stdout}{r.stderr}"
        if expect:
            assert f"## privdrift: {expect[0]}" in r.stdout, line
        if "evidence/2026-11-05-vsig/v2" in line and expect == ("FAIL", 1):
            assert "FAIL: 13 privilege changes block the merge" in r.stdout
            assert "(2 critical, 11 elevated, 4 routine)" in r.stdout
    assert (workdir / "accepted.policy").exists()
