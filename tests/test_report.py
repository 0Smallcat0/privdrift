"""PR report, GitHub annotations, refusal classification and capture flow."""
import subprocess

import pytest

from conftest import ROOT, VSIG
from privdrift.capture import BOOT_PHASE, PhaseSpec, capture
from privdrift.cli import main
from privdrift.denials import classify
from privdrift.report import MARKER

BASELINE = ROOT / "demo" / "vsig" / "system-baseline.policy"

KEPT = "2026-11-05 06:45:23 vsigd-v2 (pid:1 type:vsigd_t) failed to attach to path /dev/vsig-debug: no rule"
NOISE = "2026-11-05 06:45:24 io-sock (pid:2 uid:33 type:io_sock_t__run) failed to access /dev/usb/io-usb-otg"
SUGGESTED = ["allow_attach vsigd_t {", "    /dev/vsig-debug", "};",
             "allow dhcpcd_t self:ability {", "    nonroot", "    setuid:38", "};"]


def test_refusals_come_from_suggested_rules():
    refused, other = classify([("01", [KEPT, NOISE, NOISE] + SUGGESTED)], None)
    got = sorted((d.type, d.process, d.what) for _, d in refused)
    assert got == [("dhcpcd_t", "(log line not kept)", "use ability setuid:38 as non-root"),
                   ("vsigd_t", "vsigd-v2", "attach to path /dev/vsig-debug: no rule")]
    assert [(d.type, d.what) for _, d in other] == [("io_sock_t__run", "access /dev/usb/io-usb-otg")] * 2
    assert classify([("01", [KEPT, NOISE] + SUGGESTED)], ["vsig*"])[0][0][1].type == "vsigd_t"
    assert len(classify([("01", [KEPT, NOISE] + SUGGESTED)], ["vsig*"])[0]) == 1


def test_pr_report_puts_blocking_first_and_gives_the_accept_command(tmp_path):
    out = tmp_path / "r.md"
    assert main(["diff", str(BASELINE), "--phases", str(VSIG / "v2"), "--types", "vsig*", "--out", str(out)]) == 1
    md = out.read_text(encoding="utf-8")
    assert md.startswith(MARKER + "\n## privdrift: FAIL: 13 privilege changes block the merge")
    assert md.index("### Blocking changes") < md.index("<details><summary>Other gained privileges")
    assert "privdrift accept " in md and "--types 'vsig*'" in md
    assert main(["diff", str(BASELINE), "--phases", str(VSIG / "v1"), "--types", "vsig*", "--out", str(out)]) == 0
    md = out.read_text(encoding="utf-8")
    assert "## privdrift: PASS" in md and "privdrift accept" not in md


def test_github_annotations_and_job_summary(tmp_path, monkeypatch, capsys):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    phases = "evidence/2026-11-05-vsig/v2"
    monkeypatch.chdir(ROOT)
    assert main(["diff", str(BASELINE), "--phases", phases, "--types", "vsig*", "--github",
                 "--out", str(tmp_path / "r.md")]) == 1
    lines = capsys.readouterr().out.splitlines()
    errors = [l for l in lines if l.startswith("::error ")]
    assert len(errors) == 13 and all(l.startswith("::") for l in lines)
    mem = next(l for l in errors if "vsigd_t::mem_phys" in l)
    assert mem.startswith(f"::error file={phases}/01-start/policy.txt,line=206,title=privdrift CRITICAL%3A vsigd_t::")
    assert summary.read_text(encoding="utf-8").startswith(MARKER)
    assert main(["diff", str(BASELINE), "--phases", "evidence/2026-11-05-vsig/v1", "--types", "vsig*",
                 "--github", "--out", str(tmp_path / "r.md")]) == 0
    assert not [l for l in capsys.readouterr().out.splitlines() if l.startswith("::error")]


class FakeTarget:
    """Stands in for ssh: answers secpolgenerate commands from canned text."""
    def __init__(self, fail_first=0):
        self.calls, self.fail_first = [], fail_first

    def run(self, cmd):
        self.calls.append(cmd)
        if self.fail_first:
            self.fail_first -= 1
            return subprocess.CompletedProcess(cmd, 255, "", "connection refused")
        if cmd.startswith("test -r"):
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")
        if cmd == "cat /dev/secpolgenerate/policy":
            n = sum(c.startswith("secpolgenerate -C clear used") for c in self.calls)
            return subprocess.CompletedProcess(cmd, 0, f"type t{n}_t;\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")


def test_capture_boot_snapshot_is_taken_before_anything_is_cleared(tmp_path):
    t = FakeTarget()
    capture(t, [PhaseSpec("01-a", "true")], tmp_path, settle=0, log=lambda s: None, boot=True)
    assert (tmp_path / BOOT_PHASE / "policy.txt").read_text() == "type t0_t;\n"
    assert (tmp_path / "01-a" / "policy.txt").read_text() == "type t1_t;\n"
    first_clear = next(i for i, c in enumerate(t.calls) if "clear used" in c)
    assert t.calls.index("cat /dev/secpolgenerate/policy") < first_clear
    with pytest.raises(ValueError):
        capture(FakeTarget(), [PhaseSpec(BOOT_PHASE, "true")], tmp_path / "x", settle=0, log=lambda s: None)


def test_capture_waits_for_a_booting_target(tmp_path, monkeypatch):
    monkeypatch.setattr("privdrift.capture.time.sleep", lambda s: None)
    capture(FakeTarget(fail_first=2), [], tmp_path / "w", log=lambda s: None, boot=True, wait=60)
    assert (tmp_path / "w" / BOOT_PHASE / "policy.txt").exists()
    with pytest.raises(RuntimeError, match="not reachable"):
        capture(FakeTarget(fail_first=99), [], tmp_path / "n", log=lambda s: None, boot=True, wait=0)
    assert not (tmp_path / "n").exists()
