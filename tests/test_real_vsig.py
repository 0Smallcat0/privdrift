"""End-to-end on outputs captured from QNX 8.0 in QEMU (evidence/2026-11-05-vsig).

v1 is the reviewed release; v2 is a feature branch that maps the HPET,
adds /dev/vsig-debug and spawns an upload helper as a new derived type.
"""
import json
import subprocess
import sys

from conftest import ROOT, VSIG
from privdrift.attribute import attribute, load_phases
from privdrift.cli import main
from privdrift.diff import diff_models, gate, scope_changes
from privdrift.model import build_model, union_models
from privdrift.policy import parse_policy

# whole-system baseline: the boot-time policy plus the reviewed v1 phases
BASELINE = ROOT / "demo" / "vsig" / "system-baseline.policy"


def run_v2(run=VSIG / "v2"):
    base = build_model(parse_policy(BASELINE.read_text(encoding="utf-8")))
    phases = load_phases(run)
    obs = union_models([p.model for p in phases])
    return attribute(scope_changes(diff_models(base, obs), obs, ["vsig*"]), phases)


def test_phase_snapshots_are_real_and_complete():
    for v, n in (("v1", 3), ("v2", 4)):
        phases = load_phases(VSIG / v)
        assert len(phases) == n
        for p in phases:
            assert (VSIG / v / p.name / "exit_code").read_text().strip() == "0"
    assert "hpet_period_fs=10000000" in (VSIG / "v2" / "02-dashboard" / "stdout.txt").read_text()


def test_v2_findings_and_their_phases():
    ch = run_v2()
    by = {(c.kind, c.type, c.item): c for c in ch}
    mp = by[("ability_added", "vsigd_t", "mem_phys")]
    assert mp.tier == "critical" and mp.phases == ["01-start"]
    assert "0xfed00000-0xfed00fff" in mp.detail
    assert by[("attach_added", "vsigd_t", "/dev/vsig-debug")].phases == ["01-start"]
    reach = by[("reach_gained", "vsigd_t", "vsigd_t__run__upload")]
    assert reach.phases == ["03-debug-node"] and "network/rawsocket" in reach.detail
    # network/jailroot is allowed to every type by default, so it is not a gain
    assert "jailroot" not in reach.detail
    # secpolgenerate repeats derive_type rules in later snapshots; only the
    # phase that used the settypeid edge counts
    assert by[("derive_added", "vsigd_t__run", "upload->vsigd_t__run__upload")].phases == ["03-debug-node"]
    raw = by[("ability_added", "vsigd_t__run__upload", "network/rawsocket")]
    assert raw.phases == ["03-debug-node"]
    assert ("type_added", "vsigd_t__run__upload", "vsigd_t__run__upload") in by
    # outside the vsig* scope, but caused by it: the root login type can switch
    # into vsigd_t, so it now reaches device memory too (and needs gain_priv)
    esc = by[("reach_widened", "user_root_t", "vsigd_t")]
    assert esc.tier == "critical" and "mem_phys:0xfed00000-0xfed00fff" in esc.detail
    assert esc.phases == ["01-start"] and "also reachable from sshd_t" in esc.detail
    assert by[("ability_widened", "user_root_t", "gain_priv")].values.names == {"mem_phys"}
    assert ("reach_widened", "sshd_t", "vsigd_t") not in by      # folded into user_root_t's entry
    widen = [c for c in ch if c.widening and c.kind != "type_added"]
    # every gained privilege is tied to the phase that needed it ...
    assert all(c.phases for c in widen)
    # ... and the read-only dashboard and the stop phase needed nothing new
    assert not any(set(c.phases) <= {"02-dashboard", "04-stop"} for c in widen)


def test_gate_levels_on_v2():
    ch = run_v2()
    assert {(c.type, c.item) for c in gate(ch, "critical")} == {("vsigd_t", "mem_phys"), ("user_root_t", "vsigd_t")}
    assert len(gate(ch, "elevated")) == 13


def test_cli_exit_codes(tmp_path):
    out = tmp_path / "r.json"
    rc = main(["diff", str(BASELINE), "--phases", str(VSIG / "v2"), "--types", "vsig*",
               "--format", "json", "--out", str(out)])
    assert rc == 1
    assert json.loads(out.read_text(encoding="utf-8"))["verdict"] == "fail"
    assert main(["diff", str(BASELINE), "--phases", str(VSIG / "v1"), "--types", "vsig*"]) == 0
    assert main(["diff", str(BASELINE), "--phases", str(tmp_path)]) == 2



def test_types_matching_nothing_is_a_usage_error(tmp_path):
    # a pattern that matches no type would scope the report to nothing and
    # pass the branch; cmd.exe passes 'vsig*' to privdrift with its quotes
    for pat in ["'vsig*'", "vsgi*"]:
        assert main(["diff", str(BASELINE), "--phases", str(VSIG / "v2"), "--types", pat]) == 2
        assert main(["diff", str(BASELINE), "--phases", str(VSIG / "v2"), "--types", "vsig*", pat]) == 2
        out = tmp_path / "new.policy"
        assert main(["accept", str(BASELINE), "--phases", str(VSIG / "v2"), "--types", pat,
                     "--out", str(out)]) == 2
        assert not out.exists()

def test_accept_then_gate_passes(tmp_path):
    new_base = tmp_path / "baseline-v2.policy"
    assert main(["accept", str(BASELINE), "--phases", str(VSIG / "v2"), "--types", "vsig*",
                 "--out", str(new_base)]) == 0
    assert main(["diff", str(new_base), "--phases", str(VSIG / "v2"), "--types", "vsig*"]) == 0


def test_module_entry_point():
    r = subprocess.run([sys.executable, "-m", "privdrift", "diff", str(BASELINE), "--phases",
                        str(VSIG / "v2"), "--types", "vsig*", "--fail-on", "critical"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 1 and "mem_phys" in r.stdout


def test_fresh_image_reproduces_the_findings():
    """evidence/2026-11-05-repro: a new image built with vm/build_image.py from
    this repo, same phases.  v1 passes and v2 yields the same changes, tiers,
    detail and phases; only source line numbers differ (snapshot length)."""
    repro = VSIG.parent / "2026-11-05-repro"
    def facts(ch):
        return sorted((c.key(), c.tier, c.detail, tuple(c.phases)) for c in ch)
    assert facts(run_v2(repro / "v2")) == facts(run_v2())
    assert main(["diff", str(BASELINE), "--phases", str(repro / "v1"), "--types", "vsig*"]) == 0
