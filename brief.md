# QNX Global Hackathon: working brief — 2026-11-05

Submission in English, category Developer Tooling & Host Tools, also aimed at the bonus prize Best Use of QNX-specific Technologies (its list names "security policies", "resource managers", "native message passing" and "microkernel architecture"). Deadline 2026-12-15 14:00 Eastern = 2026-12-16 03:00 Taiwan. Stage two scores four equally weighted criteria (rules snapshot `rules/devpost-2026-11-04.html`). Nothing is public yet: no public repo, no YouTube, no Devpost project until the work is finished.

## Decision: privdrift, a least-privilege regression gate for QNX 8.0 security policies

QNX 8.0 confines each process to a security type; `secpolgenerate` learns the rules a system needs by watching it run. Nothing in the SDP tells a reviewer what a new build needs that the reviewed one did not: `secpol` dumps, filters and validates one compiled policy and has no compare option (https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html, checked 2026-11-05), and `secpolgenerate` on an enforcing image lists missing rules as policy text. privdrift captures what each test phase needs on a QEMU or board target, compares it with the reviewed baseline by effective permission (abilities and subranges, root vs non-root scope, attach/link paths, derived types, channel rules, and the `settypeid` chains by which one type can become another), ranks each widening, names the phase and source line that needed it, fails CI, and writes a new baseline that `secpolcompile` accepts.

Why it can score on each criterion:

- Technological Implementation: it runs on real QNX 8.0 end to end. Per-phase `secpolgenerate -C clear used` capture on the target, `secpolcompile` validation on the host, `mkqnximage` images in open and develop (enforcing) mode, and a demo resource manager that uses `resmgr_attach`, message passing, a derived run type and `mmap_device_memory` on the HPET. procnto refused v2 exactly the two privileges privdrift flagged. 43 pytest tests run over captured QNX output, and each was checked by mutating the logic it guards. A newly built image reproduced the same findings.
- Design: one CLI follows the review loop (`capture` → `diff` → `accept`). It produces a Markdown report for a PR, JSON for CI and exit codes 0/1/2. With `--denials fail` the gate also fails when the kernel refused something during the run. Still missing: a CI workflow, PR rendering and the video (see next steps).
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
- Found on the real system and handled: (1) running `secpolgenerate` on top of a policy reports root uses as missing when only the nonroot block grants them, although procnto allows them (`enforce-run1/root-via-nonroot-check.txt`), so emitted root blocks repeat the nonroot grants; (2) filtering a baseline to the app's types drops `user_root_t gain_priv:mem_phys`, which `secpolcompile` then rejects, so diffs run on the whole policy and `accept` carries the required `gain_priv` rules and checks the result with the compiler.

Limits stated in the README: a privilege not exercised during a run is not proven unnecessary, so it is listed but never removed automatically, and a static comparison is not a security certification.

## Next steps

1. By 11-12: a second, non-toy case. Diff the system policy between two `mkqnximage` configurations (e.g. a service turned on), so the tool is shown on QNX's own services as well as the demo.
2. By 11-19: a CI workflow example (host-side diff over committed captures; QEMU capture on a self-hosted runner) and report output that reads well as a PR comment.
3. By 11-26: a demo video under 3 minutes in English, showing the four-step story (flag → kernel refuses → accept → clean), and architecture docs.
4. Optional: a codelab for the Best Codelab/Tutorial bonus.
5. Recheck the gallery and GitHub for collisions every week until submission.
6. After the owner approves the finished work: public repo with the licence visible, YouTube upload, Devpost submission.
