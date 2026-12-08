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

Step-by-step tutorial: [confine a QNX 8.0 resource manager with a security policy](docs/codelab-secpol.md).

## Try it in one minute, without QNX

The repository keeps the snapshots privdrift captured from QNX 8.0 in QEMU
(`evidence/`), so the gate can be replayed on any machine with Python 3.10 or
later. From a clone of this repository (the commands work as written in a
POSIX shell, PowerShell and `cmd.exe`):

```sh
# no dependencies; installs the privdrift command
python -m pip install .

# release 1.0 against its reviewed baseline: PASS, exit 0
privdrift diff demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v1 --types "vsig*"

# the feature branch: FAIL, exit 1, 13 blocking changes, 2 of them critical
privdrift diff demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types "vsig*"

# a change to the QNX image instead of the application (--cryptodev=yes): FAIL, exit 1
privdrift diff evidence/2026-11-05-configs/base-config.policy --phases evidence/2026-11-05-configs/cryptodev

# after review, accept the branch and gate it again: PASS, exit 0
privdrift accept demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types "vsig*" --out accepted.policy
privdrift diff accepted.policy --phases evidence/2026-11-05-vsig/v2 --types "vsig*"
```

Without the QNX SDP, `accept` writes the baseline and says it could not run
`secpolcompile`; with the SDP environment sourced it also compiles it.
`tests/test_quickstart.py` runs exactly these commands from this README, so
they stay true. Capturing new snapshots needs QNX: see
[Build and run](#build-and-run).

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

### QNX's own services, under a changed image

The same gate reviews a change to the image instead of the application. The
baseline is the boot policy of the default `mkqnximage` image plus the demo
phases (`evidence/2026-11-05-configs/base-config.policy`); each run turns on
one image option and captures with `--boot`, so the snapshot `00-boot` holds
everything the system needed from power-on (`runs.txt` there):

| Image option | Blocking changes privdrift reports | Image enforcing the old policy with the option on |
|---|---|---|
| `--cryptodev=yes` | new service `devcrypto_t` (attaches `/dev/crypto`, connects to `devb_t` and `slogger_t`); existing services must reach it: `slogger_t` and `slogger_t__run` at boot and root's `slay` in `03-stop` need `xprocess_query` for uid 41 | procnto refuses exactly `slogger_t__run xprocess_query:41` at boot and `user_root_t xprocess_query:41` in `03-stop` |
| `--pathtrust=yes` | `dhcpcd_t` now needs `setuid:38` as non-root, at boot; 12 types gain `untrusted_exec`, ranked routine | procnto refuses exactly that `setuid` to dhcpcd; the demo still runs from the untrusted `/system` without `untrusted_exec`, which is why it ranks routine |
| `--pathtrust=yes --qtd=yes` | trust moves to the disk driver: `devb_t` and `devb_t__run` gain `path_trust` (critical) and attach `/dev/hd0t185-fs` | not run |

Two boots of the same image give the same boot policy, and the rebooted
default image passes against the baseline (`report-base-2.md`), so the
`00-boot` snapshot can be gated like a test phase.

Things that only showed up on the real system and are now handled:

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
* `/dev/secpolgenerate/errors` keeps only the last 100 log lines. At boot
  with pathtrust on, io-sock's repeated failures pushed dhcpcd's refusal out
  of the log; the rule secpolgenerate suggested for it stayed. privdrift reads
  refusals from the suggested rules, so the refusal is still reported
  (`(log line not kept)`), and calls with no suggested rule are listed apart
  as other unsuccessful calls, so open-mode noise never reads as a refusal.
* The first CI run of release 1.0 failed: the image built on that runner had
  no pre-generated SSH host keys (started from Git Bash, `mkqnximage` ran Git's
  `ssh-keygen`, which lost the empty passphrase argument and asked for a
  file name instead), so the image generated them at first boot, and
  the boot policy gained `iofunc/chown` for root, which privdrift flagged as
  critical. `vm/build_image.py` now makes the keys itself
  (`evidence/2026-11-05-ci/`).

## Explanation and suggested fix: AI proposes, privdrift proves

`privdrift explain` (or `privdrift diff --explain`) adds a plain-language
explanation to every blocking change: what it allows, the risk if the process
is compromised, why it probably appeared (test phase and snapshot line), and a
suggested fix (narrow the range, drop the grant, move it to a separate helper
type, or a code change) with the concrete policy edit.

The model writes the text; privdrift decides which fix is shown. Each proposed edit
is applied to a copy of the observed policy, and privdrift re-runs its model,
diff and gate on it, and `secpolcompile` when the SDP is installed. A fix is
shown only as **verified: removes this blocking change and adds no new
widening**, together with the unified diff of the policy that was checked.
A rejected fix goes back to the model with privdrift's reason (for example
"secpolcompile would refuse it: user_root_t could switch to vsigd_t and gain
mem_phys, which its gain_priv no longer lists"), up to `--attempts` times.
The gate verdict and the exit code never depend on the model.

On the feature branch (13 blocking changes), Claude Haiku 5.5 got all 13 fixes
verified, including `secpolcompile`, in 17 calls costing US$0.016. privdrift
rejected 4 of its 17 proposals (3 that `secpolcompile` would refuse, 1 that
did not match the policy), and with the reason sent back the model fixed
each of those changes. Claude Sonnet 5.5 got 12 of 13 (US$0.20); the change it did
not fix is shown with its rejection reason only
(`evidence/2026-12-02-explain/`).

The recorded Haiku run replays with no key and no network:

```sh
privdrift explain demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*' \
    --recorded evidence/2026-12-02-explain/recorded-claude-haiku-5-5.json --match "mem_phys granted"
```

The output below is from that recorded run (`explain-v2-hpet.md`, shortened):

```
#### CRITICAL `vsigd_t`: mem_phys granted (root and non-root): +0xfed00000-0xfed00fff; map physical memory / device registers

- What it allows: Lets the vsigd server map a fixed hardware register block (one 4 KB page at
  0xfed00000) directly into its memory, so it can read and write device registers. ...
- Risk if the process is compromised: An attacker who takes over vsigd could read or change the
  device's control registers directly, bypassing the operating system's normal access checks. ...
- Why it appeared: The 01-start test phase needs this register mapping during startup, ...
- Suggested fix (verified: removes this blocking change from vsigd_t and adds no new widening; the
  moved grant sits only on the new helper type vsigd_init_t, which no existing type can switch to,
  and is reviewed as that type's own grant): Move the register-mapping right out of the
  long-running vsigd_t into a separate startup-only type, ...
- Also clears: 1 other blocking change

+type vsigd_init_t;
+allow vsigd_init_t self:ability {
+    nonroot
+    mem_phys:4275044352-4275048447
+};
 ...
-    mem_phys:4275044352-4275048447
```

Live runs:

```sh
# Anthropic (default model claude-haiku-5-5; --model claude-sonnet-5-5 for Sonnet)
export PRIVDRIFT_ANTHROPIC_KEY=...        # or ANTHROPIC_API_KEY
privdrift diff demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*' --explain

# any OpenAI-compatible server, for example a local model
privdrift explain demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*' \
    --llm-url http://localhost:11434/v1 --model <model name>

# no model: privdrift's own text and fixes, verified the same way
privdrift explain demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*' --offline
```

With no key set, `--explain` prints one notice line and uses the offline
text; exit codes stay the same. `--usage-log` writes tokens and cost per call,
`--max-cost` stops calling the model at a spend limit, and `--record` saves
the answers for replay. In the PR comment the section sits, folded, under the
blocking table and is marked as model-written and verified by privdrift; the
JSON report carries the same fields (`explanation_meta`, `explanations`).

**Prompt injection.** The model sees only the structured diff fields, never
source code. Type names, paths and values come from the system under test, so
they are passed as quoted data inside tags that the instructions declare
untrusted. Every answer must match a JSON schema (fixed fields, length limits,
edits restricted to policy names and values); an answer that fails is dropped
and the offline text is shown instead. Model text is escaped before it goes
into the Markdown report (no HTML, links or images), and no edit is shown unless privdrift verified it.

## Requirements

Replaying the recorded captures (`diff`, `accept`, the tests) needs only
Python. Capturing from a QNX target needs:

* QNX SDP 8.0 (free non-commercial licence via QNX Everywhere), with the
  security policy packages that provide `secpolgenerate`.
* A Linux host or WSL 2 with `qemu-system-x86_64` (KVM if available).
* Python 3.10 or later; privdrift uses only the standard library.
  `pytest` for the tests, PyYAML for `ci/run_local.py`.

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
privdrift capture --target CMD [--boot] [--phases FILE] --out DIR
                  [--wait S] [--settle S] [--timeout S]
privdrift diff BASELINE [OBSERVED] [--phases DIR] [--types GLOB...]
               [--fail-on critical|elevated|any] [--denials report|fail]
               [--format md|json] [--out FILE] [--github]
privdrift accept BASELINE [OBSERVED] [--phases DIR] [--types GLOB...] --out FILE
privdrift explain BASELINE [OBSERVED] [--phases DIR] [--types GLOB...] [--format md|json] [--out FILE]
                  [--model NAME] [--llm-url URL] [--offline] [--recorded FILE] [--record FILE]
                  [--match TEXT] [--attempts N] [--usage-log CSV] [--max-cost USD]
```

`diff --explain` takes the same explanation options and adds the section to
its report.

* A phase file has one `name: command` per line; `#` starts a comment.
* `capture --boot` first saves what the system needed from power-on until
  the capture started, as phase `00-boot`: the snapshot to gate when the
  image changes rather than the application. `--wait` keeps retrying the
  first connection while the target boots.
* `diff` reads the observed policy from a file or from the per-phase
  snapshots written by `capture`. Snapshots from an enforcing image list only
  what the baseline lacked; privdrift detects that from the file header.
* `--types` limits the report to matching types, but the comparison always
  covers the whole policy, so escalation paths into those types and the
  `gain_priv` rules they require are still reported.
* Unsuccessful calls in `/dev/secpolgenerate/errors` are split in two: a call
  secpolgenerate suggests a rule for was refused by the policy (on an
  enforcing image: exactly what the baseline is missing; `--denials fail`
  blocks on it); a call with no suggested rule (a missing device node, say)
  is listed as another unsuccessful call and never blocks.
* Statements privdrift does not model (for example `mount_point`) are compared
  as text and reported as `UNANALYZED`, which blocks at every level: nothing
  is silently treated as safe.
* The Markdown report puts the verdict and the blocking changes first, folds
  the rest into collapsible sections, and ends a failing report with the
  `accept` command that would take the changes into the baseline. `--github`
  prints one annotation per gained privilege on the snapshot line that shows
  it and appends the report to the job summary.
* Exit status: 0 pass, 1 blocking change (or, with `--denials fail`, a call
  the policy refused during a phase), 2 usage, parse or target error. A
  `--types` pattern that matches no type in the baseline or the observed
  policy is a usage error (exit 2), so a typo or a quote the shell kept
  cannot scope the report to nothing and pass the gate.

Not exercising a privilege in a run does not prove it is unnecessary; such
privileges are listed for information and never removed automatically.

## In CI

`.github/workflows/privdrift.yml` gates a pull request in two jobs:

1. `capture`, on a self-hosted runner with the QNX SDP and QEMU: builds the
   application and an open image, boots it, runs `privdrift capture --boot`
   and uploads the snapshots. It skips pull requests from forks, so code
   from outside the repository never runs on the runner.
2. `gate`, on `ubuntu-latest` (Python only): `privdrift diff --denials fail
   --github` against the baseline committed in the repository. The check
   fails on a blocking change; the report goes to the job summary and to one
   pull request comment that is updated on every push.

Runner specifics (SDP path, SSH key, port, how QEMU starts, how to reach the
target) are environment variables of the runner with defaults in the
workflow. `ci/run_local.py` runs both jobs of the workflow file on a
workstation, each in a fresh copy of the working tree, and keeps every step's
log, the job summary, the annotations and the artifacts:

```sh
python ci/run_local.py .github/workflows/privdrift.yml capture gate \
    --env PHASES=demo/vsig/phases-v1.txt --out run/ci-v1
```

Run this way against QNX 8.0 in QEMU (`evidence/2026-11-05-ci/`), each run
building and booting a new image: release 1.0 passes (exit 0), and the
feature branch fails (exit 1) with the same 13 blocking changes as the first
capture, each annotated on its snapshot line; `gate/summary.md` is the PR
comment. Locally there is no pull request, so the comment step is skipped.

`.github/workflows/tests.yml` runs the test suite on every push.

## Tests

```sh
python -m pytest
```

The tests run against policies and snapshots captured from QNX 8.0 in QEMU
(`evidence/`). Tests that need the QNX policy compiler find it through
`QNX_HOST` and are skipped without the SDP.

## Layout

Architecture, data flow, exit codes, CI and known limitations: [docs/architecture.md](docs/architecture.md).

```
privdrift/        the tool (policy parser, effective-permission model, diff, report, capture,
                  explain: model-written explanations with privdrift-verified fixes)
demo/vsig/        demo resource manager, test phases, baseline policies
vm/               build_image.py (mkqnximage wrapper), run-qemu.sh, mkqnximage snippets
.github/workflows privdrift.yml (the merge gate), tests.yml
ci/               run_local.py: runs workflow jobs on a workstation
evidence/         outputs captured from QNX 8.0: boot policies, phase snapshots, enforcing runs,
                  image configurations, local CI runs
tests/            pytest suite over that evidence
```

## License

Apache License 2.0 (`LICENSE`).
