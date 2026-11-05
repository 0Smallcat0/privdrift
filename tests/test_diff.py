"""Semantic diff: each case has a known answer."""
from conftest import OPEN_BOOT
from privdrift.diff import diff_models, gate
from privdrift.emit import emit_policy
from privdrift.model import build_model
from privdrift.policy import parse_policy

REAL = OPEN_BOOT.read_text(encoding="utf-8")


def d(base, new):
    return diff_models(build_model(parse_policy(base)), build_model(parse_policy(new)))


def kinds(changes):
    return {(c.kind, c.type, c.item, c.tier) for c in changes}


def test_identical_real_policy_has_no_changes():
    assert d(REAL, REAL) == []


def test_reordering_and_splitting_is_not_a_change():
    a = "type x_t; allow x_t self:ability { nonroot spawn fork setuid:5 };"
    b = "type x_t; allow x_t self:ability { nonroot fork };\nallow x_t self:ability {nonroot setuid:5 spawn};"
    assert d(a, b) == []


def test_range_widening_to_root_id_is_critical():
    a = "type x_t; allow x_t self:ability { nonroot setuid:100 };"
    b = "type x_t; allow x_t self:ability { nonroot setuid:0,100 };"
    ch = d(a, b)
    assert len(ch) == 1 and ch[0].kind == "ability_widened" and ch[0].tier == "critical"
    assert "ID 0 (root)" in ch[0].detail


def test_root_only_becoming_nonroot():
    a = "type x_t; allow x_t self:ability { io:0 };"
    b = "type x_t; allow x_t self:ability { nonroot io:0 };"
    ch = d(a, b)
    assert [(c.kind, c.scope, c.tier) for c in ch] == [("ability_to_nonroot", "nonroot", "critical")]


def test_removal_is_reported_but_not_blocking():
    a = "type x_t; allow x_t self:ability { nonroot spawn mem_lock };"
    b = "type x_t; allow x_t self:ability { nonroot spawn };"
    ch = d(a, b)
    assert [c.kind for c in ch] == ["ability_removed"]
    assert gate(ch, "any") == []


def test_unbounded_after_bounded_is_widening():
    a = "type x_t; allow x_t self:ability { nonroot mem_phys:0x1000-0x1fff };"
    b = "type x_t; allow x_t self:ability { nonroot mem_phys };"
    ch = d(a, b)
    assert [c.kind for c in ch] == ["ability_widened"] and ch[0].values.unbounded


def test_new_settypeid_target_reports_escalation_path():
    new = REAL.replace("settypeid:sshd_t__privsep,user_root_t",
                       "settypeid:sshd_t__privsep,user_root_t,pci_server_t")
    assert new != REAL
    ch = d(REAL, new)
    reach = [c for c in ch if c.kind == "reach_gained"]
    assert [(c.type, c.item, c.tier) for c in reach] == [("sshd_t", "pci_server_t", "critical")]
    assert "mem_phys" in reach[0].detail and "io:0" in reach[0].detail


def test_two_hop_reach():
    base = ("type a_t; type b_t; type c_t; allow a_t self:ability { nonroot settypeid:b_t };"
            " allow c_t self:ability { nonroot interrupt:5 };")
    new = base + " allow b_t self:ability { nonroot settypeid:c_t };"
    reach = [c for c in d(base, new) if c.kind == "reach_gained"]
    # a_t -> b_t -> c_t is new only because b_t -> c_t is: reported once, on b_t
    assert [(c.type, c.item, c.tier) for c in reach] == [("b_t", "c_t", "critical")]
    assert "interrupt:5" in reach[0].detail and "also reachable from a_t" in reach[0].detail


def test_existing_path_that_now_yields_more():
    base = ("type a_t; type b_t; allow a_t self:ability { nonroot settypeid:b_t };"
            " allow b_t self:ability { nonroot spawn };")
    new = base + " allow b_t self:ability { nonroot io:0 };"
    ch = d(base, new)
    esc = [c for c in ch if c.kind == "reach_widened"]
    assert [(c.type, c.item, c.tier) for c in esc] == [("a_t", "b_t", "critical")]
    assert "io:0" in esc[0].detail and "spawn" not in esc[0].detail


def test_attach_and_link_tiers():
    new = "type x_t; allow_attach x_t { /dev/vsig *:/ }; allow_link x_t /proc/boot/ldqnx-64.so.2;"
    k = kinds(d("type x_t;", new))
    assert ("attach_added", "x_t", "/dev/vsig", "elevated") in k
    assert ("attach_added", "x_t", "*:/", "critical") in k
    assert ("link_added", "x_t", "/proc/boot/ldqnx-64.so.2", "critical") in k


def test_unmodelled_statement_is_never_silent():
    ch = d("type x_t;", "type x_t; mount_point 0:0 rw-rw-rw- /dev/vsig;")
    assert [(c.kind, c.tier) for c in ch] == [("unanalyzed_added", "unknown")]
    assert gate(ch, "critical") == ch


def test_custom_ability_default_allowed_is_no_effect():
    base = "ability network/jailroot allow { root nonroot }; type x_t;"
    new = base + " allow x_t self:ability { nonroot network/jailroot };"
    ch = d(base, new)
    assert [(c.kind, c.widening) for c in ch] == [("ability_default", False)]


def test_dynamic_default_widening():
    ch = d("ability network/rawsocket allow { root };", "ability network/rawsocket allow { root nonroot };")
    assert [(c.kind, c.tier) for c in ch] == [("dynamic_default", "critical")]


def test_emit_round_trip_is_semantically_identical():
    m = build_model(parse_policy(REAL))
    again = build_model(parse_policy(emit_policy(m)))
    assert diff_models(m, again) == []


def test_emitted_root_block_repeats_nonroot_grants():
    # secpolgenerate on top of a policy (--secpol=develop) reports root uses
    # granted only by a nonroot block as missing (evidence/2026-11-05-enforce-run1)
    text = emit_policy(build_model(parse_policy("type x_t; allow x_t self:ability { nonroot setgid:0 spawn };")))
    blocks = [b for b in text.split("allow x_t self:ability {")[1:]]
    assert len(blocks) == 2
    assert "nonroot" in blocks[0] and "nonroot" not in blocks[1]
    assert "setgid:0" in blocks[1] and "spawn" in blocks[1]
