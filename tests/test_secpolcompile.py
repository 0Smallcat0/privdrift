"""The QNX policy compiler is the oracle for every policy privdrift writes."""
import subprocess
from pathlib import Path

from conftest import OPEN_BOOT, ROOT, VSIG
from privdrift.attribute import load_phases
from privdrift.cli import main
from privdrift.emit import emit_policy
from privdrift.model import build_model, filter_model, union_models
from privdrift.policy import parse_policy


def compile_ok(exe, path, tmp_path):
    r = subprocess.run([exe, "-o", str(tmp_path / "out.bin"), str(path)], capture_output=True, text=True)
    return r.returncode == 0, r.stdout + r.stderr


def test_real_generated_policy_compiles(secpolcompile, tmp_path):
    ok, out = compile_ok(secpolcompile, OPEN_BOOT, tmp_path)
    assert ok, out


def test_emitted_policy_compiles(secpolcompile, tmp_path):
    p = tmp_path / "emitted.policy"
    p.write_text(emit_policy(build_model(parse_policy(OPEN_BOOT.read_text(encoding="utf-8")))), encoding="utf-8")
    ok, out = compile_ok(secpolcompile, p, tmp_path)
    assert ok, out


def test_committed_baselines_compile(secpolcompile, tmp_path):
    for name in ("system-baseline.policy", "system-baseline-v2.policy"):
        ok, out = compile_ok(secpolcompile, ROOT / "demo" / "vsig" / name, tmp_path)
        assert ok, (name, out)


def test_accept_with_type_scope_compiles(secpolcompile, tmp_path, monkeypatch):
    monkeypatch.setenv("QNX_HOST", str(Path(secpolcompile).parent.parent.parent))
    acc = tmp_path / "accepted.policy"
    base = ROOT / "demo" / "vsig" / "system-baseline.policy"
    assert main(["accept", str(base), "--phases", str(VSIG / "v2"), "--types", "vsig*", "--out", str(acc)]) == 0


def test_naive_type_filter_is_rejected_by_the_compiler(secpolcompile, tmp_path):
    """Keeping only vsig* rules drops user_root_t's gain_priv:mem_phys, and
    secpolcompile refuses the result: user_root_t may switch into vsigd_t,
    which now holds mem_phys."""
    base = build_model(parse_policy((ROOT / "demo" / "vsig" / "system-baseline.policy").read_text(encoding="utf-8")))
    obs = union_models([p.model for p in load_phases(VSIG / "v2")])
    naive = tmp_path / "naive.policy"
    naive.write_text(emit_policy(union_models([base, filter_model(obs, ["vsig*"])])), encoding="utf-8")
    ok, out = compile_ok(secpolcompile, naive, tmp_path)
    assert not ok
    assert "user_root_t" in out and "settypeid:vsigd_t" in out and "mem_phys" in out


def test_compiler_rejects_undeclared_type(secpolcompile, tmp_path):
    # the oracle must be able to say no, or the tests above prove nothing
    p = tmp_path / "bad.policy"
    p.write_text("allow ghost_t self:ability { spawn };\n", encoding="utf-8")
    ok, _ = compile_ok(secpolcompile, p, tmp_path)
    assert not ok
