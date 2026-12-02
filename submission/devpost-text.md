# Devpost project page: privdrift (final text)

Paste each block into the matching Devpost field. Everything below the line
"Sources for every number" is for us, not for Devpost.

## Project name (60 characters max)

privdrift: least-privilege CI gate for QNX 8.0

## Elevator pitch / tagline (200 characters max; this one is 191)

Catch privilege creep before it merges: privdrift records what each test needs under QNX 8.0 security policies, compares it with the reviewed baseline by meaning, and fails CI when it widens.

## Submission form fields (from the rules)

- Category: Developer Tooling & Host Tools
- Bonus prize: Best Use of QNX-specific Technologies (security policies, resource managers, native message passing, microkernel architecture)
- Code repository: the public GitHub URL (Apache-2.0 licence, `LICENSE` at the root)
- Video: the public YouTube URL (under 3 minutes)
- QNX version, target, toolchain: QNX OS 8.0 x86_64 in QEMU (KVM), image built with `mkqnximage`; demo built with `qcc -Vgcc_ntox86_64`; host tool in Python 3.10+
- New or existing: new, created during the submission period (first commit 2026-11-04)

## About the project

### Inspiration

On QNX, a driver is not part of the kernel. It is an ordinary process, and its access to device memory, interrupts and the pathname space is a grant in the security policy. That makes the policy the real isolation boundary of a QNX system, and QNX 8.0 gives you the tools to build one: `secpol` types confine every process, and `secpolgenerate` learns the rules a system needs by watching it run.

What nothing in the SDP tells you is **what changed**. When a feature branch is re-learned, the new policy is hundreds of lines that look like the old one. `secpol` dumps and validates a single policy but has no compare option. A single new `mem_phys` range, `allow_attach` path or `settypeid` target is easy to approve without noticing, and in automotive, industrial and medical systems that one line is the difference between a contained service and one that can touch hardware. We wanted the policy to be reviewed like code: every release, every pull request, with the build failing when privileges widen.

### What it does

privdrift is a least-privilege regression gate for QNX 8.0 security policies. It follows the review loop in three commands:

1. **capture**: boots the image (QEMU or a board) with `secpolgenerate` running, runs your test phases over SSH, and saves what *each phase* needed (`secpolgenerate -C clear used` between phases). `--boot` also saves everything the system needed from power-on, so image changes are gated, not only application changes.
2. **diff**: compares what was observed with the reviewed baseline by effective permission, not by text: abilities and their subranges, root versus non-root grants, attach and link paths, derived types, channel rules, and the `settypeid` chains by which one type can become another. Every widening is ranked critical, elevated or routine, tied to the test phase and the snapshot line that needed it, and the gate exits 1. With `--denials fail` it also fails on calls the policy refused during the run.
3. **accept**: after review, writes the new baseline and runs QNX's own `secpolcompile` on it, so what you commit is what QNX will load.

On the demo, a vehicle-signal resource manager (`/dev/vsig`) whose feature branch adds HPET hardware timestamps, a debug node and an upload helper, privdrift blocks the branch with **13 blocking changes out of 17 gained privileges, 2 of them critical**:

- `vsigd_t` gains `mem_phys 0xfed00000-0xfed00fff`: it now maps the HPET registers.
- `user_root_t` could already become `vsigd_t`, which now yields `mem_phys` too: the root login reaches device memory. A text diff of `vsigd_t` alone would never show this.

Then we asked the kernel. On an image that **enforces** the release baseline, release 1.0 runs clean, and procnto refuses the branch exactly the two privileges privdrift flagged in its start phase: `resmgr_attach /dev/vsig-debug: Permission denied` and `mmap_device_memory HPET: Operation not permitted`. The feature does not crash. It silently reports `hpet_period_fs=0`, the kind of failure that ships. Under the baseline written by `privdrift accept`, every branch phase runs with no refusal and no missing rule.

The same gate reviews QNX's own services when the **image** changes. Turning on `--cryptodev=yes` produces 7 blocking changes: a new `devcrypto_t` service, plus `slogger_t` and root's `slay` needing `xprocess_query` for the new process; an image enforcing the old policy refuses exactly those calls. Turning on `--pathtrust=yes` makes `dhcpcd_t` need `setuid:38` as non-root at boot, which the enforcing image also refuses, while 12 types gaining `untrusted_exec` are correctly ranked routine.

It is built for CI: a two-job GitHub Actions workflow (QEMU capture on a self-hosted runner, gate on `ubuntu-latest`) posts one sticky pull-request comment that leads with the verdict and the blocking changes, adds one annotation per gained privilege on the snapshot line that shows it, and ends with the exact `accept` command. JSON output and exit codes 0/1/2 fit any other CI.

**AI proposes, privdrift proves.** `privdrift explain` (or `diff --explain`) gives each blocking change an explanation a non-QNX reviewer can follow: what it allows, the risk if the process is compromised, why it probably appeared, and a suggested fix with the concrete policy edit. The model sees only the structured diff fields, never source code, and answers in a fixed JSON schema. It does not decide which fix is shown. privdrift applies every proposed edit to a copy of the policy, re-runs its model, diff and gate, and compiles the result with QNX's `secpolcompile` (as in every run reported here). A fix is offered only as "verified: removes this blocking change and adds no new widening", with the diff of the policy that was checked. A rejected fix goes back to the model with privdrift's reason. On the branch's 13 blocking changes, Claude Haiku 5.5 got **13 of 13 fixes verified in 17 calls for US$0.016**. privdrift rejected 4 of its proposals, 3 of them because its check showed `secpolcompile` would refuse the policy, and with the reason sent back the model fixed each of those changes. For the critical HPET grant, the verified fix moves `mem_phys` to a new startup helper type that no other type can switch to, which also clears the root-login escalation. The gate verdict never depends on the model. Without a key it falls back to privdrift's own text with the same exit codes, and a recorded run replays with no key and no network.

**Try it in one minute, without QNX:** the repository keeps the snapshots captured from QNX 8.0, so `python -m pip install .` followed by the five commands in the README replays the release (PASS), the branch (FAIL, 13 blocking), the cryptodev image change (FAIL) and the accept-and-regate loop (PASS). A test runs those README commands as written, on every push, on Python 3.10 and 3.12.

### How we built it

- **On real QNX 8.0.** QNX SDP 8.0 (QNX Everywhere licence). `vm/build_image.py` wraps `mkqnximage --type=qemu --arch=x86_64` to build images in open mode (observe everything) and develop mode (enforce a given policy); images boot in QEMU 8.2.2 with KVM, and `privdrift capture` drives them over SSH. No board is needed.
- **A QNX-native demo.** `demo/vsig/vsigd.c` is a resource manager built with `qcc`: it serves signals over native message passing through `resmgr_attach`, maps the HPET with `mmap_device_memory`, drops to its derived run type with `secpol_transition_type()`, and spawns its upload helper into a derived type with `secpol_posix_spawnattr_settypeid()`.
- **A policy model, not a text diff.** `privdrift/policy.py` parses the QNX 8.0 policy language (`type`, `allow`, `allow_attach`, `allow_link`, attributes, ranges, `nonroot` blocks, `derive_type`, `gain_priv`, defaults); it parses the entire boot policy of an open image (30 types) with no opaque statements. `model.py` expands it into effective grants per type and scope and computes which types can reach which through `settypeid`; `diff.py` ranks each change; `attribute.py` ties it to a phase and line. Anything not modelled (for example `mount_point`) is compared as text and reported as UNANALYZED, which always blocks: nothing is silently treated as safe.
- **Closed against QNX's own tools.** `emit.py` writes baselines back as policy text, and every accepted baseline is checked with `secpolcompile`.
- **A model that has to pass the gate.** `privdrift/explain.py` calls the Anthropic Messages API (or any OpenAI-compatible server, or nothing with `--offline`) over the standard library, with JSON-schema structured output. Each answer is schema-checked again locally, and each proposed edit is applied to a copy of the policy model and proven with the same diff, gate and `secpolcompile` used for every baseline. Type names and paths from the system under test are passed as quoted, untrusted data. A per-call usage log and a spend cap keep the cost visible; the full Haiku and Sonnet runs on the branch cost US$0.22 together.
- **Tested on captured QNX output.** 92 pytest tests run over policies and snapshots captured from QNX 8.0 (`evidence/`). `ci/run_local.py` runs both jobs of the workflow file on a workstation; run that way, each run building and booting a new image, the release passed and the branch failed with the same 13 blocking changes. Python standard library only.

Where to verify the QNX connection: `demo/vsig/vsigd.c` (QNX resource-manager and secpol APIs), `vm/build_image.py` and `vm/run-qemu.sh` (mkqnximage images in QEMU), `privdrift/capture.py` (`secpolgenerate` on the target), `privdrift/cli.py` (`secpolcompile` on the host), `evidence/` (every capture, enforcing run and report from QNX 8.0, with how each was made in `runs.txt`).

### Challenges we ran into

Four behaviours only showed up on the real system, and each is now handled in code:

- **A per-application baseline would not compile.** Keeping only the application's types dropped the `gain_priv:mem_phys` that `user_root_t` needs to keep switching into `vsigd_t`, and `secpolcompile` rejects such a policy. privdrift now always diffs the whole policy, keeps escalation paths into the selected types, and carries the required `gain_priv` rules into the accepted baseline.
- **Root grants that procnto allows but secpolgenerate reports as missing.** A root-only block may leave out what the `nonroot` block already grants, yet `secpolgenerate` running on top of such a policy lists those root uses as missing rules. privdrift writes root blocks in full.
- **A 100-line refusal log.** `/dev/secpolgenerate/errors` keeps only the last 100 lines; with pathtrust on, io-sock's repeated failures pushed dhcpcd's refusal out of the log. privdrift reads refusals from secpolgenerate's suggested rules instead, so the refusal is still reported, and calls with no suggested rule are listed apart so open-mode noise never reads as a refusal.
- **The gate caught our own CI.** The first CI run of release 1.0 failed: the image built on that runner had no pre-generated SSH host keys (Git Bash's `ssh-keygen` lost an empty passphrase argument), so the image generated them at first boot and root's boot policy gained `iofunc/chown`. privdrift blocked it as critical. `vm/build_image.py` now creates the keys itself.

### Accomplishments that we're proud of

- The kernel agrees with the tool. On enforcing images, procnto refused the branch exactly the two start-phase privileges privdrift flagged, refused exactly the `xprocess_query:41` calls flagged for cryptodev, and refused exactly dhcpcd's `setuid` flagged for pathtrust.
- The accept loop is closed: the baseline privdrift writes compiles with `secpolcompile` and, enforced on QNX, runs every branch phase with no refusal and no missing rule.
- It is reproducible. A new image built from the README steps reproduced the same changes, tiers and phases; two boots of the same image gave the same boot policy, so even the boot can be gated like a test phase.
- It finds escalation, not just edits: the critical `user_root_t` finding is a reach through `settypeid`, invisible to any line diff of the application's own type.
- Every AI-suggested fix that a reviewer sees has passed the same gate and `secpolcompile`: 13 of 13 on the branch, for under two cents.

### What we learned

- On a microkernel, least privilege is concrete and testable. Because drivers and services are processes, "can this service touch device memory" is a single policy grant that a CI job can check on every change, something a monolithic kernel cannot offer.
- A permission that is missing does not always crash. Under the old policy the branch kept running and returned `hpet_period_fs=0`, which is why the gate has to compare privileges and not wait for tests to fail.
- `secpolgenerate` observes faithfully, but only relative to the policy it runs on top of, and its log is bounded. A review tool has to work from what it suggests, not from what it happens to log.
- Not exercising a privilege in a run does not prove it is unnecessary, so privdrift lists unused privileges for information and never removes them automatically.

### What's next for privdrift

- Run the workflow on a QNX board as a self-hosted runner, so the capture job exercises real peripherals instead of QEMU.
- SARIF output, so findings appear in GitHub code scanning next to other security checks.
- Model `mount_point` and the remaining statements that are compared as text today.
- A policy-review codelab built on the vsig demo: from an open image to an enforced, gated baseline.

## Built with

python, c, qnx, qnx-sdp-8.0, qnx-security-policy, secpolgenerate, secpolcompile, mkqnximage, qcc, qemu, kvm, wsl, github-actions, pytest, anthropic-claude-api

## Try it out (links)

- GitHub repository (public URL at submission time)
- README section "Try it in one minute, without QNX"

---

## Sources for every number and claim (not for Devpost)

All paths are in `D:\contests\qnx\`. Checked 2026-11-09.

| Claim in the text | Source |
|---|---|
| `secpol` has no compare option | `policy-feasibility.md` last bullet; `brief.md` Decision paragraph (QNX docs URL, checked 2026-11-05) |
| 13 blocking of 17 gained, 2 critical (11 elevated, 4 routine) | `evidence/2026-11-05-vsig/report-v2.md` lines 2 and 6; replayed 2026-11-09 with `privdrift diff demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*'` (exit 1) |
| `vsigd_t mem_phys 0xfed00000-0xfed00fff`; `user_root_t` reach via `settypeid vsigd_t` | same report, the two CRITICAL rows |
| procnto refuses exactly the two start-phase privileges; quoted error strings | `evidence/2026-11-05-enforce/report-v2.md` (2 refused, both `01-start`); `evidence/2026-11-05-enforce/vsigd-v2-stderr.txt` lines 3-4 |
| `hpet_period_fs=0` | `evidence/2026-11-05-enforce/v2/02-dashboard/stdout.txt` lines 1-3 |
| accepted baseline: no refusal, no missing rule | `evidence/2026-11-05-enforce-accepted/report-v2.md` (PASS) |
| cryptodev: 7 blocking changes, `devcrypto_t`, `xprocess_query:41` | `evidence/2026-11-05-configs/report-cryptodev.md` line 2 and blocking table |
| enforcing cryptodev image refuses exactly the flagged calls | `evidence/2026-11-05-configs/report-enforce-cryptodev.md`; `README.md` image-option table |
| pathtrust: `dhcpcd_t setuid:38`, enforcing image refuses it; 12 types gain `untrusted_exec`, routine | `evidence/2026-11-05-configs/report-pathtrust.md` (1 blocking; 12 routine `untrusted_exec` rows counted 2026-11-09), `report-enforce-pathtrust.md` (1 refused) |
| 30 types in the open boot policy, no opaque statements | `evidence/2026-11-05-open-boot/policy.txt` (30 `type` lines, counted 2026-11-09); `brief.md` Results |
| CI run: release PASS, branch FAIL with the same 13 | `evidence/2026-11-05-ci/runs.txt` |
| first CI run failed on SSH host keys, `iofunc/chown` critical | `evidence/2026-11-05-ci/runs.txt` (v1-no-host-keys) |
| reproducible on a new image; two boots same policy | `evidence/2026-11-05-repro/report-v2.md` (13 blocking); `evidence/2026-11-05-configs/report-base-2.md` (PASS) |
| 100-line errors log, dhcpcd refusal pushed out | `README.md` "Things that only showed up on the real system", third bullet |
| root-via-nonroot reported missing | `evidence/2026-11-05-enforce-run1/root-via-nonroot-check.txt` |
| 92 pytest tests | `py -3.12 -m pytest -q` on 2026-12-02 with the SDP present: 92 passed (65 before the explain feature, 27 in `tests/test_explain.py`) |
| Haiku 13 of 13 verified, 17 calls, US$0.016, checked with `secpolcompile` | `evidence/2026-12-02-explain/explain-v2-claude-haiku-5-5.json` `meta` (verified 13, rejected 0, calls 17, cost_usd 0.016184, checked_by includes secpolcompile); per-call rows in `notes/explain-api-usage.csv` |
| 4 of Haiku's 17 proposals rejected, 3 by privdrift's gain_priv check ("secpolcompile would refuse it"), 1 not matching the policy; each of those changes then verified | same file, `explanations[*].attempts` (gain_priv of `user_root_t`: 1 rejected; gain_priv of `vsigd_t`: 2; settypeid of `vsigd_t`: 1) |
| HPET fix: move `mem_phys` to new helper type, also clears the `user_root_t` escalation | same file, the `vsigd_t` `mem_phys` row: `move_to_new_type` to `vsigd_init_t`, `also_removes` lists the `user_root_t` reach; replay `evidence/2026-12-02-explain/explain-v2-hpet.md` |
| Haiku + Sonnet full runs US$0.22 together | `explain-v2-claude-haiku-5-5.json` 0.016184 + `explain-v2-claude-sonnet-5-5.json` 0.202118 |
| model sees only structured diff fields; schema; untrusted data; offline fallback with same exit codes | `privdrift/explain.py` (`facts`, `prompt`, `SCHEMA`, `validate`); `tests/test_explain.py` (schema drops, markup injection, missing key keeps exit 1 and 0) |
| recorded run replays with no key and no network | `evidence/2026-12-02-explain/recorded-claude-haiku-5-5.json`; `tests/test_explain.py` recorded-replay test (13 of 13 verified, network patched to fail) |
| quick start runs on Python 3.10 and 3.12 | 2026-11-09: fresh clone, `uv venv --python 3.10`, `pip install .[test]`, the five README commands gave exit 0/1/1/0/0, 65 passed; WSL Ubuntu Python 3.12.3 fresh clone: install ok, branch FAIL 13, 58 passed 7 skipped (no SDP) |
| QEMU 8.2.2 + KVM | `evidence/2026-11-05-ci/runs.txt` header; `evidence/2026-11-05-configs/runs.txt` header |
| QNX APIs in the demo | `demo/vsig/vsigd.c` lines 110 (`secpol_posix_spawnattr_settypeid`), 135-146 (`resmgr_attach`, `mmap_device_memory`), 153 (`secpol_transition_type`) |
| first commit 2026-11-04 | `git log --reverse` (66468a0, 2026-11-04 10:30 +0800); submission period starts 2026-11-02 (rules) |
| Python standard library only | `pyproject.toml` `dependencies = []` |

Not claimed anywhere in the text: that unexercised privileges are unnecessary, that the tool certifies security, that the model's explanation text is correct (only its fixes are verified, by privdrift), any run of a local or OpenAI-compatible model (that backend is tested with a mocked server only), any run on physical QNX hardware, any user or customer.
