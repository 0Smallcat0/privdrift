# QNX Global Hackathon: working brief — 2026-11-05

Submission in English, category Developer Tooling & Host Tools, also aimed at the bonus prize Best Use of QNX-specific Technologies (its list names "security policies", "resource managers", "native message passing" and "microkernel architecture"). Deadline 2026-12-15 14:00 Eastern = 2026-12-16 03:00 Taiwan. Stage two scores four equally weighted criteria (rules snapshot `rules/devpost-2026-11-04.html`). Nothing is public yet: no public repo, no YouTube, no Devpost project until the work is finished.

## Decision: privdrift, a least-privilege regression gate for QNX 8.0 security policies

QNX 8.0 confines each process to a security type; `secpolgenerate` learns the rules a system needs by watching it run. Nothing in the SDP tells a reviewer what a new build needs that the reviewed one did not: `secpol` dumps, filters and validates one compiled policy and has no compare option (https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html, checked 2026-11-05), and `secpolgenerate` on an enforcing image lists missing rules as policy text. privdrift captures what each test phase needs on a QEMU or board target, compares it with the reviewed baseline by effective permission (abilities and subranges, root vs non-root scope, attach/link paths, derived types, channel rules, and the `settypeid` chains by which one type can become another), ranks each widening, names the phase and source line that needed it, fails CI, and writes a new baseline that `secpolcompile` accepts.

Why it can score on each criterion:

- Technological Implementation: it runs on real QNX 8.0 end to end. Per-phase `secpolgenerate -C clear used` capture on the target, `secpolcompile` validation on the host, `mkqnximage` images in open and develop (enforcing) mode, and a demo resource manager that uses `resmgr_attach`, message passing, a derived run type and `mmap_device_memory` on the HPET. procnto refused v2 exactly the two privileges privdrift flagged. On QNX's own services, turning on `--cryptodev` or `--pathtrust` made procnto, under the old policy, refuse exactly what privdrift flagged from the open-mode boot. The GitHub workflow ran end to end on a workstation (new image each run): release passes, branch blocked with the same 13 changes. 63 pytest tests run over captured QNX output.
- Design: one CLI follows the review loop (`capture` → `diff` → `accept`). The PR report leads with the verdict and blocking changes, folds the rest, and ends with the `accept` command; `--github` adds line annotations and the job summary; a two-job workflow (QEMU capture on a self-hosted runner, gate on ubuntu-latest) posts one sticky PR comment. JSON and exit codes 0/1/2 for other CI. With `--denials fail` the gate also fails on calls the policy refused during the run. Still missing: the video (see next steps).
- Potential Impact: on QNX, drivers and services are user-space processes, so a driver's access to device memory, interrupts or I/O ports is a policy grant that can be reviewed. On a monolithic kernel that access is implicit. That makes the policy the real isolation boundary in the automotive, industrial and medical systems QNX serves. Privilege creep across releases is the concrete failure. In the evidence, a feature branch that needs device memory does not crash under the old policy: it silently returns `hpet_period_fs=0`. privdrift catches this before merge.
- Innovation: it treats a QNX policy as a versioned, reviewable artifact, not a one-off generated file. It goes beyond a text diff with escalation reach (the root login type reaching `mem_phys` through `settypeid vsigd_t`) and attribution of each change to a test phase. Two behaviours were found only on the real system, and only someone working at this level would hit them; both are handled (see results).

## Candidates compared

| | Candidate | Verdict | Reason |
|---|---|---|---|
| A | privdrift: semantic policy diff + CI gate + enforce loop | chosen | uncovered gap (collision check below); fully proven on QNX 8.0 in QEMU; hits four items of the bonus list |
| B | live denial explainer on `libsecpolev` events | dropped | would compete with `secpolgenerate` for the same events; privdrift now reports kernel refusals from `/dev/secpolgenerate/errors` |
| C | `pathtrust` hardening codelab | keep as optional codelab-bonus material | a tutorial, not a product; weak on Design and Impact alone |
| D | QNX Hypervisor guest isolation in QEMU | dropped | needs nested virtualization in WSL, unverified; enabling it would mean changing Windows settings |

Exclusion list (what most entrants, and most AI models asked directly, would build): ROS/robot demos; generic AI or LLM assistants and MCP agents for QNX; anything that re-implements `secpolgenerate`; plain text policy diffs; trace/Perfetto/priority-inversion analyzers; jitter tools; buildfile linters and SBOM generators; ports of libraries or languages; camera or sensor AI on boards; "AI explains the finding" layers.

## Collision check (2026-11-05 14:00 Taiwan)

- Hackathon gallery, forum and updates: no projects or posts (https://qnx.devpost.com/project-gallery , https://qnx.devpost.com/forum_topics , https://qnx.devpost.com/updates). Devpost search: https://devpost.com/software/search?query=qnx . READMEs of 38 public QNX 8.0 repos were read (READMEs saved in the job's tmp research folder).
- Closest: Blueprint (https://github.com/DmitriyTopka/qnx-blueprint , https://devpost.com/software/blueprint-z0cune) writes a YAML contract of channel-connect rules into secpol and checks a learned policy against it. It covers channel connects only: no version-to-version diff, no abilities, ranges or root scope, no `settypeid` reach, no phase attribution and no enforcement loop.
- https://github.com/moustafa991982/QNX-Resource-manager-attacks-with-Secpol-enabled : supply-chain attack demos plus a lint for one entropy-access pattern. https://github.com/Gronner/secpol-pars : a Rust parser of the policy language (2025-03, parser only, no diff).
- GitHub search for "secpolgenerate", "qnx security policy" and "qnx policy diff": no repositories.
- Crowded areas avoided: traces (https://github.com/NikhilGogu/qnx-trace-studio , https://github.com/seunghyeon1004/pathfinder-qnx , https://github.com/Aschenbath/kevscope , https://github.com/CVasilopoulos/qnx-ipcscope , https://github.com/Basekick-Labs/rtcollector-qnx); MCP (https://github.com/NikhilGogu/qnx-mcp , https://github.com/martinPisacreta/qnx-host-mcp , https://github.com/qnx-ports/qnx-agent-skills); buildfiles/SBOM (https://github.com/bswyzzard/ifslint , https://github.com/emilhuseyn/qbom , https://github.com/FENGJIA666/BootWeave); ports (https://github.com/emilhuseyn/qnx-zenoh-pico , https://github.com/altinayselman/wamr-qnx , https://github.com/gavin-rose/elixir-qnx); jitter (https://devpost.com/software/jitterscope-real-time-loop-jitter-on-qnx-8-0); AI safety cages (https://devpost.com/software/neuroguard-rt-qnx-8-0-surgical-ai-safety-cage).
- Past QNX hackathon winners were praised for completeness, an end-to-end flow and architecture docs (https://qnx.software/en/blog/2026/qnx-at-cuhacking-6), so polish counts as much as the idea.

## How QNX runs here

QNX SDP 8.0 (free non-commercial licence) is at `D:\qnx\qnx800`. `vm/build_image.py` wraps `mkqnximage --type=qemu --arch=x86_64`, run on Windows inside `qnxsdp-env.bat`. Images boot in QEMU 8.2.2 with KVM inside WSL Ubuntu (`vm/run-qemu.sh <image-dir> <port> start|stop|status`), and `privdrift capture` reaches them over SSH run through WSL. No board is needed. No Windows setting was changed.

## Results (all from QNX 8.0)

- `evidence/2026-11-05-open-boot/`: the boot policy of an open image (30 types), parsed with no opaque statements.
- `evidence/2026-11-05-vsig/`: v1 passes (`report-v1.md`). v2 fails (`report-v2.md`) with 17 gained privileges (2 critical, 11 elevated, 4 routine), 13 of them blocking. The critical ones: `vsigd_t mem_phys 0xfed00000-0xfed00fff` in phase 01-start, and `user_root_t` reaching that `mem_phys` through `settypeid vsigd_t`.
- `evidence/2026-11-05-enforce/`: the image enforces the v1 baseline. v1 runs clean. For v2, procnto refuses exactly the flagged `/dev/vsig-debug` attach and `mem_phys` (`resmgr_attach ... Permission denied`, `mmap_device_memory HPET: Operation not permitted`), and the feature silently returns `hpet_period_fs=0`.
- `evidence/2026-11-05-enforce-accepted/`: the image enforces the baseline written by `privdrift accept`. Every v2 phase exits 0 with no refusal and no missing rule.
- `evidence/2026-11-05-repro/`: a new image built from the repo steps reproduces the same changes, tiers and phases.
- `evidence/2026-11-05-configs/`: QNX's own services under image options, baseline = default image boot + demo phases. `--cryptodev=yes`: new `devcrypto_t` plus `xprocess_query:41` for `slogger_t`, `slogger_t__run` (boot) and `user_root_t` (`03-stop`); the image enforcing the old policy refuses exactly those two. `--pathtrust=yes`: `dhcpcd_t setuid:38` as non-root (boot); the enforcing image refuses exactly that, and runs the demo from the untrusted partition without `untrusted_exec`, so that ability ranks routine. `--pathtrust=yes --qtd=yes`: `devb_t`/`devb_t__run` gain `path_trust` (critical). Two boots give the same boot policy.
- `evidence/2026-11-05-ci/`: `.github/workflows/privdrift.yml` run with `ci/run_local.py` (both jobs, new image each run). v1 exit 0; v2 exit 1 with 13 blocking changes and 13 line annotations, identical to the first capture. The first attempt failed because the image lacked pre-generated SSH host keys (Git's `ssh-keygen` lost an empty argument under Git Bash), so first boot needed `iofunc/chown` for root; privdrift blocked it as critical, and `vm/build_image.py` now makes the keys.
- Found on the real system and handled: (1) running `secpolgenerate` on top of a policy reports root uses as missing when only the nonroot block grants them, although procnto allows them (`enforce-run1/root-via-nonroot-check.txt`), so emitted root blocks repeat the nonroot grants; (2) filtering a baseline to the app's types drops `user_root_t gain_priv:mem_phys`, which `secpolcompile` then rejects, so diffs run on the whole policy and `accept` carries the required `gain_priv` rules and checks the result with the compiler. (3) `/dev/secpolgenerate/errors` keeps only 100 lines; dhcpcd's refusal was pushed out by io-sock noise, so refusals are read from secpolgenerate's suggested rules, and calls with no suggested rule are reported apart and never block.

Limits stated in the README: a privilege not exercised during a run is not proven unnecessary, so it is listed but never removed automatically, and a static comparison is not a security certification.

## Next steps

1. Done 11-05 (moved up from 11-12 and 11-19): QNX's own services under two image options, and the CI workflow with PR report, run locally.
2. By 11-26: a demo video under 3 minutes in English, showing the story (flag → kernel refuses → accept → clean, plus the image-option case and the CI check), and architecture docs.
3. Optional: run the workflow on GitHub (private repository, self-hosted runner) for screenshots of the PR check and comment; needs the owner's approval.
4. Optional: a codelab for the Best Codelab/Tutorial bonus.
5. Recheck the gallery and GitHub for collisions every week until submission.
6. After the owner approves the finished work: public repo with the licence visible, YouTube upload, Devpost submission.
