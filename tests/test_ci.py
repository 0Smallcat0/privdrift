"""The merge gate workflow run end to end on real QNX 8.0
(evidence/2026-11-05-ci, see runs.txt there)."""
import re

from conftest import ROOT, VSIG, EVIDENCE
from privdrift.attribute import attribute, load_phases
from privdrift.diff import diff_models, gate, scope_changes
from privdrift.model import build_model, union_models
from privdrift.policy import parse_policy
from privdrift.report import MARKER

CI = EVIDENCE / "2026-11-05-ci"
BASE = build_model(parse_policy((ROOT / "demo/vsig/system-baseline.policy").read_text(encoding="utf-8")))


def found(phases_dir):
    phases = load_phases(phases_dir)
    obs = union_models([p.model for p in phases])
    ch = attribute(scope_changes(diff_models(BASE, obs), obs, ["vsig*"]), phases)
    return {(c.kind, c.type, c.item, c.scope, c.tier, tuple(x for x in c.phases if x != "00-boot"))
            for c in ch if c.widening}, gate(ch, "elevated")


def test_the_release_passes_and_the_branch_is_blocked():
    v1 = (CI / "v1" / "gate" / "summary.md").read_text(encoding="utf-8")
    v2 = (CI / "v2" / "gate" / "summary.md").read_text(encoding="utf-8")
    assert v1.startswith(MARKER + "\n## privdrift: PASS\n")
    assert v2.startswith(MARKER + "\n## privdrift: FAIL: 13 privilege changes block the merge\n")
    assert (CI / "v1" / "gate" / "log.txt").read_text(encoding="utf-8").endswith("=== job gate: success\n")
    assert (CI / "v2" / "gate" / "log.txt").read_text(encoding="utf-8").endswith("=== job gate: failure\n")
    errors = [l for l in (CI / "v2" / "gate" / "annotations.txt").read_text(encoding="utf-8").splitlines()
              if l.startswith("::error ")]
    assert len(errors) == 13 and all(l.startswith("::error file=captures/") for l in errors)
    assert not (CI / "v1" / "gate" / "annotations.txt").read_text(encoding="utf-8")


def test_ci_captures_reproduce_the_findings():
    """A third image, built and captured by the workflow, gives the same
    changes, tiers and phases as the first capture."""
    for v in ("v1", "v2"):
        assert found(CI / v / "artifacts" / "privdrift-captures")[0] == found(VSIG / v)[0]
    assert len(found(CI / "v2" / "artifacts" / "privdrift-captures")[1]) == 13


def test_an_image_without_host_keys_changes_the_boot_policy():
    caps = CI / "v1-no-host-keys" / "artifacts" / "privdrift-captures"
    _, blocking = found(caps)
    assert [(c.kind, c.type, c.item, c.scope, c.tier, c.source) for c in blocking] == [
        ("dynamic_default", "(all types)", "iofunc/chown", "root", "critical", "00-boot/policy.txt:43")]
    log = (CI / "v1-no-host-keys" / "capture" / "log.txt").read_text(encoding="utf-8")
    assert "Warning: Host file 'local/misc_files/ssh_host_ed25519_key' missing." in log
    fixed = (CI / "v1" / "artifacts" / "privdrift-captures" / "00-boot" / "policy.txt").read_text(encoding="utf-8")
    assert "iofunc/chown" not in fixed
    assert "missing" not in (CI / "v1" / "capture" / "log.txt").read_text(encoding="utf-8")


def test_no_key_material_or_home_paths_in_the_ci_evidence():
    home = re.compile(r"[A-Za-z]:[\\/]Users[\\/]|/mnt/[a-z]/Users/|/home/[^/\s]+/")
    for f in CI.rglob("*"):
        if f.is_file():
            text = f.read_text(encoding="utf-8", errors="replace")
            assert "PRIVATE KEY" not in text and not home.search(text), f
