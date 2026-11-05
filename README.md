# privdrift

A least-privilege regression gate for QNX OS 8.0 security policies.

QNX 8.0 can confine every process to a security type (`secpol`), and
`secpolgenerate` can learn the rules a system needs by watching it run. What
it cannot tell you is **what changed**: when a feature branch is re-learned,
the new policy is hundreds of lines that look like the old one, and a single
new `mem_phys` range, `allow_attach` or `settypeid` target is easy to approve
without noticing. privdrift turns that into a merge check:

1. **capture**: boot the image in QEMU (or on a board) with `secpolgenerate`
   running, run your test phases, and save what *each phase* needed
   (`secpolgenerate -C clear used` between phases).
2. **diff**: compare the observed privileges with the reviewed baseline policy
   by meaning, not text: abilities and their subranges, root versus non-root
   grants, attach and link paths, derived types, channel rules and the
   `settypeid` chains a type can take to become another type. Every widening
   is ranked (critical / elevated / routine), tied to the test phase that
   needed it, and the gate exits 1.
3. **accept**: after review, write the new baseline. privdrift runs
   `secpolcompile` on it, so what you commit is what QNX will load.

## What it found on QNX 8.0

The demo in `demo/vsig` is a small resource manager, `/dev/vsig`, that serves
vehicle signals over QNX message passing and drops to its derived run type
after attaching. Release 1.0 is the reviewed baseline. A feature branch adds
hardware timestamps, a debug node and an upload helper. Run under
`secpolgenerate` in QEMU (`evidence/2026-11-05-vsig/`), privdrift reports
for the branch (`report-v2.md`, exit 1):

| Tier | Type | Change | Phase |
|---|---|---|---|
| CRITICAL | `vsigd_t` | `mem_phys` 0xfed00000-0xfed00fff (maps the HPET registers) | `01-start` |
| CRITICAL | `user_root_t` | can already become `vsigd_t`, which now yields `mem_phys` too: the root login reaches device memory | `01-start` |
| elevated | `vsigd_t` | may attach `/dev/vsig-debug` | `01-start` |
| elevated | `vsigd_t` | can now become new type `vsigd_t__run__upload`, gaining `network/rawsocket` and a channel to `io_sock_t` | `03-debug-node` |

The read-only dashboard phase needed nothing new; release 1.0 against its
own baseline passes (exit 0).

The same test phases were then run on images that **enforce** the policies
(`mkqnximage --secpol=develop`):

* Under the 1.0 baseline (`evidence/2026-11-05-enforce/`), 1.0 runs clean,
  and procnto refuses the branch exactly the two privileges privdrift
  flagged in `01-start`: `resmgr_attach /dev/vsig-debug: Permission denied`
  and `mmap_device_memory HPET: Operation not permitted`. The feature does not
  crash; it silently reports `hpet_period_fs=0`.
* Under the baseline written by `privdrift accept`
  (`evidence/2026-11-05-enforce-accepted/`), every branch phase runs with no
  refusal and no missing rule.

Two things only showed up on the real system and are now handled:

* Keeping just the application's types when accepting drops the
  `gain_priv:mem_phys` that `user_root_t` needs to keep switching into
  `vsigd_t`; `secpolcompile` rejects such a policy. privdrift always diffs the
  whole policy, keeps the escalation paths into the selected types, and
  carries the needed `gain_priv` rules into the accepted baseline.
* A root-only rule block may leave out what the `nonroot` block already
  grants (procnto allows it), but `secpolgenerate` running on top of such a
  policy lists those root uses as missing rules
  (`evidence/2026-11-05-enforce-run1/`). privdrift writes the root block in
  full.

## Requirements

* QNX SDP 8.0 (free non-commercial licence via QNX Everywhere), with the
  security policy packages that provide `secpolgenerate`.
* A Linux host or WSL 2 with `qemu-system-x86_64` (KVM if available).
* Python 3.10 or later; privdrift uses only the standard library.
  `pytest` for the tests.

## Build and run

Target: QNX OS 8.0 x86_64 in QEMU, built with `mkqnximage`; toolchain `qcc
-Vgcc_ntox86_64`.

```sh
source ~/qnx800/qnxsdp-env.sh          # Windows: call qnxsdp-env.bat
make -C demo/vsig                      # vsigd-v1, vsigd-v2, vsig-dash, vsig-upload

# 1. an image that observes everything (secpolgenerate, nothing restricted)
python vm/build_image.py open --secpol open --ssh-ident ~/.ssh/id_ed25519.pub
vm/run-qemu.sh vm/images/open 2222 start      # Windows: run this inside WSL

# 2. capture the test phases of each version
T="ssh -i ~/.ssh/id_ed25519 -o StrictHostKeyChecking=no -p 2222 root@127.0.0.1"
# Windows host: use WSL's ssh ("wsl.exe -d Ubuntu -- ssh ..."); Windows OpenSSH
# fails on the forwarded port with "Corrupted MAC on input"
python -m privdrift capture --target "$T" --phases demo/vsig/phases-v1.txt --out run/v1
python -m privdrift capture --target "$T" --phases demo/vsig/phases-v2.txt --out run/v2

# 3. gate the branch against the reviewed baseline
python -m privdrift diff demo/vsig/system-baseline.policy --phases run/v2 --types 'vsig*'
echo $?                                        # 1: privileges widened

# 4. after review, write the new baseline (compiled with secpolcompile)
python -m privdrift accept demo/vsig/system-baseline.policy --phases run/v2 \
    --types 'vsig*' --out demo/vsig/system-baseline-v2.policy

# 5. optional: confirm on an image that enforces a baseline
python vm/build_image.py enforce-v1 --secpol develop \
    --policy demo/vsig/system-baseline.policy --ssh-ident ~/.ssh/id_ed25519.pub
vm/run-qemu.sh vm/images/enforce-v1 2223 start
python -m privdrift capture --target "${T/2222/2223}" --phases demo/vsig/phases-v2.txt --out run/enf-v2
python -m privdrift diff demo/vsig/system-baseline.policy --phases run/enf-v2 --types 'vsig*' --denials fail
```

`demo/vsig/system-baseline.policy` is the boot-time policy of the `open`
image plus the 1.0 phases (`privdrift accept
evidence/2026-11-05-open-boot/policy.txt --phases evidence/2026-11-05-vsig/v1`).
A new image built with steps 1 to 3 reproduces the same findings, tiers and
phases (`evidence/2026-11-05-repro/`).

## Commands

```
privdrift capture --target CMD --phases FILE --out DIR [--settle S] [--timeout S]
privdrift diff BASELINE [OBSERVED] [--phases DIR] [--types GLOB...]
               [--fail-on critical|elevated|any] [--denials report|fail]
               [--format md|json] [--out FILE]
privdrift accept BASELINE [OBSERVED] [--phases DIR] [--types GLOB...] --out FILE
```

* A phase file has one `name: command` per line; `#` starts a comment.
* `diff` reads the observed policy from a file or from the per-phase
  snapshots written by `capture`. Snapshots from an enforcing image list only
  what the baseline lacked; privdrift detects that from the file header.
* `--types` limits the report to matching types, but the comparison always
  covers the whole policy, so escalation paths into those types and the
  `gain_priv` rules they require are still reported.
* Statements privdrift does not model (for example `mount_point`) are compared
  as text and reported as `UNANALYZED`, which blocks at every level: nothing
  is silently treated as safe.
* Exit status: 0 pass, 1 blocking change (or, with `--denials fail`, a
  privilege refused by the kernel during a phase), 2 usage, parse or target
  error.

Not exercising a privilege in a run does not prove it is unnecessary; such
privileges are listed for information and never removed automatically.

## Tests

```sh
python -m pytest
```

The tests run against policies and snapshots captured from QNX 8.0 in QEMU
(`evidence/`). Tests that need the QNX policy compiler find it through
`QNX_HOST` and are skipped without the SDP.

## Layout

```
privdrift/        the tool (policy parser, effective-permission model, diff, report, capture)
demo/vsig/        demo resource manager, test phases, baseline policies
vm/               build_image.py (mkqnximage wrapper), run-qemu.sh, mkqnximage snippets
evidence/         outputs captured from QNX 8.0: open-mode boot, phase snapshots, enforcing runs
tests/            pytest suite over that evidence
```

## License

Apache License 2.0 (`LICENSE`).
