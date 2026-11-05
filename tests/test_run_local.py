"""ci/run_local.py: runs workflow jobs the way GitHub would."""
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT / "ci"))
import run_local  # noqa: E402

WORKFLOW = """
env:
  GREETING: hello
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          mkdir out && cat input.txt > out/data.txt
          echo "$GREETING from $GITHUB_JOB" >> "$GITHUB_STEP_SUMMARY"
      - uses: actions/upload-artifact@v4
        with: {name: data, path: out}
  check:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with: {name: data, path: got}
      - run: echo "::error file=got/data.txt,line=1::found $(cat got/data.txt)"; exit 3
      - run: echo never
      - if: always() && github.event_name == 'pull_request'
        env: {PR: "${{ github.event.pull_request.number }}"}
        run: echo "commenting on $PR"
"""


@pytest.fixture
def repo(tmp_path):
    if not shutil.which("git") or not shutil.which(run_local._default_shell()):
        pytest.skip("needs git and bash")
    r = tmp_path / "repo"
    (r / ".github" / "workflows").mkdir(parents=True)
    (r / ".github" / "workflows" / "w.yml").write_text(WORKFLOW, encoding="utf-8")
    (r / "input.txt").write_text("42\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    return r


def test_jobs_steps_artifacts_and_conditions(repo, tmp_path):
    out = tmp_path / "out"
    rc = run_local.main([str(repo / ".github/workflows/w.yml"), "--out", str(out), "--work", str(tmp_path / "w"),
                         "--event", "pull_request", "--pr", "7"])
    assert rc == 1                                            # check failed, like a red PR check
    assert (out / "build" / "summary.md").read_text() == "hello from build\n"
    assert (out / "check" / "annotations.txt").read_text() == "::error file=got/data.txt,line=1::found 42\n"
    log = (out / "check" / "log.txt").read_text()
    assert "--- step 3: echo never: skipped" in log and "commenting on 7" in log
    assert str(tmp_path / "w") not in log and "$GITHUB_WORKSPACE" in log


def test_env_overrides_and_event(repo, tmp_path):
    out = tmp_path / "out"
    run_local.main([str(repo / ".github/workflows/w.yml"), "build", "check", "--out", str(out),
                    "--work", str(tmp_path / "w"), "--env", "GREETING=hi"])
    assert (out / "build" / "summary.md").read_text() == "hi from build\n"
    assert 'echo "commenting on $PR": skipped' in (out / "check" / "log.txt").read_text()   # not a PR event
    # a second run reuses its own workspace; a directory it did not create is refused
    (tmp_path / "w2" / "build").mkdir(parents=True)
    with pytest.raises(SystemExit):
        run_local.main([str(repo / ".github/workflows/w.yml"), "build", "--out", str(out), "--work", str(tmp_path / "w2")])


def test_expressions():
    fn = {"always": lambda: True, "success": lambda: False, "failure": lambda: True, "cancelled": lambda: False}
    ctx = {"github.event_name": "pull_request", "env.EMPTY": ""}.get
    ev = lambda e: run_local.evaluate(e, lambda p: ctx(p, ""), fn)  # noqa: E731
    assert ev("always() && github.event_name == 'pull_request'") is True
    assert ev("github.event_name == 'PULL_REQUEST'") is True       # string compare ignores case
    assert ev("!success() && (failure() || false)") is True
    assert ev("env.EMPTY || 'fallback'") == "fallback"
    assert ev("github.event_name != 'push' && 'it''s'") == "it's"
    with pytest.raises(ValueError):
        ev("success() &&")
