"""QNX's own system services under two image configurations
(evidence/2026-11-05-configs, see runs.txt there).

The baseline is the reviewed policy of the default image.  Turning on an
mkqnximage option is the change under review: privdrift must report what it
adds to the system's privileges, and an image that enforces the old policy
with the option on must refuse exactly what privdrift flagged.
"""
from conftest import EVIDENCE
from privdrift.attribute import attribute, load_phases
from privdrift.cli import main
from privdrift.denials import classify, parse_denials
from privdrift.diff import diff_models, gate
from privdrift.model import build_model, union_models
from privdrift.policy import parse_policy

CFG = EVIDENCE / "2026-11-05-configs"
BASE = CFG / "base-config.policy"


def changes(run):
    base = build_model(parse_policy(BASE.read_text(encoding="utf-8")))
    phases = load_phases(CFG / run)
    return attribute(diff_models(base, union_models([p.model for p in phases])), phases)


def refused(run):
    phases = load_phases(CFG / run)
    assert all(p.delta for p in phases)                     # an enforcing (develop) target
    r, _ = classify([(p.name, p.errors) for p in phases], None)
    return sorted((ph, d.type, d.what) for ph, d in r)


def blocking(run):
    return {(c.type, c.item): c for c in gate(changes(run), "elevated")}


def rules(path):
    return [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]


def test_boot_policy_is_the_same_on_every_boot():
    assert rules(CFG / "base-1" / "00-boot" / "policy.txt") == rules(CFG / "base-2" / "00-boot" / "policy.txt")
    assert main(["diff", str(BASE), "--phases", str(CFG / "base-2")]) == 0


def test_base_config_baseline_is_reproducible(tmp_path):
    out = tmp_path / "base-config.policy"
    assert main(["accept", str(CFG / "base-1" / "00-boot" / "policy.txt"), "--phases", str(CFG / "base-1"),
                 "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == BASE.read_text(encoding="utf-8")


def test_base_config_compiles(secpolcompile, tmp_path):
    import subprocess
    r = subprocess.run([secpolcompile, "-o", str(tmp_path / "s.bin"), str(BASE)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_cryptodev_adds_a_service_and_touches_existing_ones():
    ch = changes("cryptodev")
    assert [c.type for c in ch if c.kind == "type_added"] == ["devcrypto_t"]
    b = blocking("cryptodev")
    assert set(b) == {("devcrypto_t", "channel_connect"), ("devcrypto_t", "pathspace"),
                      ("devcrypto_t", "/dev/crypto"), ("slogger_t", "xprocess_query"),
                      ("slogger_t__run", "xprocess_query"), ("sshd_t", "user_root_t"),
                      ("user_root_t", "xprocess_query")}
    assert b[("devcrypto_t", "channel_connect")].values.names == {"devb_t", "slogger_t"}
    # devcrypto runs as uid 41: the logger and root's slay must now be able to query it
    for t in ("slogger_t__run", "user_root_t"):
        assert b[(t, "xprocess_query")].values.contains_value(41)
    assert b[("slogger_t__run", "xprocess_query")].phases == ["00-boot"]
    assert b[("user_root_t", "xprocess_query")].phases == ["03-stop"]


def test_cryptodev_under_the_old_policy_is_refused_what_was_flagged():
    assert refused("enforce-cryptodev") == [
        ("00-boot", "slogger_t__run", "use ability xprocess_query:41 as non-root"),
        ("03-stop", "user_root_t", "use ability xprocess_query:41 as root"),
    ]
    flagged = blocking("cryptodev")
    for ph, t, _ in refused("enforce-cryptodev"):
        assert ph in flagged[(t, "xprocess_query")].phases
    assert main(["diff", str(BASE), "--phases", str(CFG / "enforce-cryptodev"), "--denials", "fail"]) == 1


def test_pathtrust_without_a_trusted_system_partition():
    ch = changes("pathtrust")
    assert set(blocking("pathtrust")) == {("dhcpcd_t", "setuid")}
    c = blocking("pathtrust")[("dhcpcd_t", "setuid")]
    assert c.kind == "ability_to_nonroot" and c.values.render() == "38" and c.phases == ["00-boot"]
    ue = {c.type for c in ch if c.item == "untrusted_exec" and c.kind == "ability_added"}
    assert {"sshd_t", "io_sock_t", "dhcpcd_t", "vsigd_t", "vsig_dash_t"} <= ue and len(ue) == 12
    assert all(c.tier == "routine" for c in ch if "untrusted_exec" in c.detail)


def test_pathtrust_under_the_old_policy():
    """procnto refuses dhcpcd exactly the setuid privdrift flagged.  The log
    line itself was pushed out of secpolgenerate's 100-line error log by
    io-sock; the suggested rule stayed and the console shows the refusal."""
    assert refused("enforce-pathtrust") == [("00-boot", "dhcpcd_t", "use ability setuid:38 as non-root")]
    errs = (CFG / "enforce-pathtrust" / "00-boot" / "errors.txt").read_text(encoding="utf-8").splitlines()
    assert len(parse_denials(errs)) == 100 and not any("dhcpcd_t" in l for l in errs if "failed to" in l)
    assert "ping (pid:" in (CFG / "enforce-pathtrust" / "boot-console.txt").read_text(encoding="utf-8", errors="replace")
    # untrusted_exec is not in the old policy, yet the demo still ran from the
    # untrusted /system partition: the grant is routine, not a gate
    base = build_model(parse_policy(BASE.read_text(encoding="utf-8")))
    assert "untrusted_exec" not in base.get("vsig_dash_t").abilities
    assert "speed_kph=" in (CFG / "enforce-pathtrust" / "02-dashboard" / "stdout.txt").read_text()
    assert not any("untrusted_exec" in w for _, _, w in refused("enforce-pathtrust"))


def test_pathtrust_with_qtd_moves_trust_to_the_disk_driver():
    ch = changes("pathtrust-qtd")
    assert not any(c.item == "untrusted_exec" for c in ch)
    b = blocking("pathtrust-qtd")
    assert {k for k, c in b.items() if c.tier == "critical"} == {("devb_t", "path_trust"), ("devb_t__run", "path_trust")}
    assert ("devb_t", "/dev/hd0t185-fs") in b
