"""Cross-check against the kernel: the same phases run on a QNX 8.0 image
whose types are restricted to the reviewed v1 baseline (mkqnximage
--secpol=develop --policy=demo/vsig/system-baseline.policy).

What privdrift flags statically for v2 must be exactly what procnto refuses
when v2 runs under the v1 baseline, and v1 must run clean.
"""
from conftest import EVIDENCE, ROOT, VSIG
from privdrift.attribute import load_phases
from privdrift.cli import main
from privdrift.denials import filter_denials, parse_denials
from privdrift.model import build_model
from privdrift.policy import parse_policy
from test_real_vsig import run_v2

ENF = EVIDENCE / "2026-11-05-enforce"
RUN1 = EVIDENCE / "2026-11-05-enforce-run1"
SYSBASE = ROOT / "demo" / "vsig" / "system-baseline.policy"


def vsig_denials(run, version):
    out = []
    for p in load_phases(run / version):
        out += [(p.name, d) for d in filter_denials(parse_denials(p.errors), ["vsig*"])]
    return out


def test_parse_denial_lines():
    ds = parse_denials([
        "2026-11-05 06:39:32 vsigd-v2 (pid:1490966 type:vsigd_t) failed to use ability mem_phys:4275044352-4275048447 as non-root",
        "2026-11-05 06:39:22 io-sock (pid:331790 uid:33 type:io_sock_t__run) failed to access /dev/usb/io-usb-otg",
        "allow_attach vsigd_t {",
    ])
    assert [(d.process, d.uid, d.type) for d in ds] == [("vsigd-v2", None, "vsigd_t"), ("io-sock", 33, "io_sock_t__run")]
    assert ds[0].what == "use ability mem_phys:4275044352-4275048447 as non-root"


def test_enforced_image_used_the_committed_baseline():
    assert (ENF / "system-baseline.policy").read_bytes() == SYSBASE.read_bytes()


def test_v1_runs_clean_under_its_baseline():
    for p in load_phases(ENF / "v1"):
        assert (ENF / "v1" / p.name / "exit_code").read_text().strip() == "0"
        assert p.delta and not p.model.types      # nothing the baseline lacked
    assert vsig_denials(ENF, "v1") == []
    assert "speed_kph=47" in (ENF / "v1" / "02-dashboard" / "stdout.txt").read_text()


def test_kernel_refuses_exactly_what_privdrift_flagged():
    denied = vsig_denials(ENF, "v2")
    assert [(ph, d.type, d.what) for ph, d in denied] == [
        ("01-start", "vsigd_t", "attach to path /dev/vsig-debug: no rule"),
        ("01-start", "vsigd_t", "use ability mem_phys:4275044352-4275048447 as non-root"),
    ]
    flagged = {(c.kind, c.type, c.item): c for c in run_v2()}
    mp = flagged[("ability_added", "vsigd_t", "mem_phys")]
    assert mp.values.intervals == ((4275044352, 4275048447),)     # 0xfed00000-0xfed00fff
    assert mp.phases == ["01-start"]
    assert flagged[("attach_added", "vsigd_t", "/dev/vsig-debug")].phases == ["01-start"]
    # the user-visible effect: the feature silently degrades
    assert "hpet_period_fs=0" in (ENF / "v2" / "02-dashboard" / "stdout.txt").read_text()
    assert (ENF / "v2" / "03-debug-node" / "exit_code").read_text().strip() == "1"
    err = (ENF / "vsigd-v2-stderr.txt").read_text()
    assert "resmgr_attach /dev/vsig-debug: Permission denied" in err
    assert "mmap_device_memory HPET: Operation not permitted" in err


def test_cli_on_enforcing_capture():
    args = ["diff", str(SYSBASE), "--phases", str(ENF / "v2"), "--types", "vsig*"]
    assert main(args) == 0                         # no widening in the files themselves
    assert main(args + ["--denials", "fail"]) == 1  # but the kernel refused two privileges
    assert main(["diff", str(SYSBASE), "--phases", str(ENF / "v1"), "--types", "vsig*",
                 "--denials", "fail"]) == 0


def test_root_block_must_repeat_nonroot_grants():
    """Run 1 enforced a baseline whose root-only block left out what the
    nonroot block already grants.  procnto allowed root those uses (no
    denial), but secpolgenerate still listed them as missing rules; run 2,
    with the root block repeating them, lists nothing."""
    run1 = build_model(parse_policy((RUN1 / "system-baseline.policy").read_text(encoding="utf-8")))
    ur = run1.get("user_root_t")
    assert "devb_t" in ur.abilities["channel_connect"]["root"].names   # granted via the nonroot block
    check1 = (RUN1 / "root-via-nonroot-check.txt").read_text()
    assert "cat_rc=0" in check1 and "channel_connect:devb_t" in check1.split("---policy", 1)[1]
    assert "user_root_t" not in check1.split("---errors", 1)[1].split("---policy", 1)[0]
    reported1 = {t for p in load_phases(RUN1 / "v1") for t in p.model.types}
    assert reported1 == {"user_root_t"}
    check2 = (ENF / "root-via-nonroot-check.txt").read_text()
    assert "cat_rc=0" in check2 and "allow" not in check2.split("---policy", 1)[1]


def test_accepted_baseline_lets_v2_run_clean():
    """After review, `privdrift accept` wrote system-baseline-v2.policy; an
    image enforcing it runs every v2 phase with no refusal and no missing rule."""
    acc = EVIDENCE / "2026-11-05-enforce-accepted"
    assert (acc / "system-baseline-v2.policy").read_bytes() == (ROOT / "demo" / "vsig" / "system-baseline-v2.policy").read_bytes()
    phases = load_phases(acc / "v2")
    assert [p.name for p in phases] == ["01-start", "02-dashboard", "03-debug-node", "04-stop"]
    for p in phases:
        assert (acc / "v2" / p.name / "exit_code").read_text().strip() == "0"
        assert p.delta and not p.model.types
    assert vsig_denials(EVIDENCE / "2026-11-05-enforce-accepted", "v2") == []
    assert "hpet_period_fs=10000000" in (acc / "v2" / "02-dashboard" / "stdout.txt").read_text()
    assert "upload=done" in (acc / "v2" / "03-debug-node" / "stdout.txt").read_text()
