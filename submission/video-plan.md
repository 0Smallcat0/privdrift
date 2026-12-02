# privdrift demo video: storyboard draft (2026-11-09; explain scene added 2026-12-02)

Target 2:50 (rules: under 3 minutes, judges need not watch past 3:00; public
on YouTube; must show the project running on the device it was built for; no
third-party trademarks or unlicensed music). English narration, about 365
words at 130-150 wpm. Order follows the judging criteria: Technological
Implementation first (also the first tie-break criterion), then Design,
Potential Impact, Innovation. Every number on screen is from
`submission/devpost-text.md`'s source table.

Production: narration track first (video-talkcraft skeleton, English TTS
voice, word timestamps); the QNX scenes are real screen recordings of QEMU in
WSL and a terminal, not mock-ups; the PR comment and README shots use
video-shotcraft camera cards on real pages; final pass with motion-showreel
`inspect.mjs qa`. Music: none, or a self-generated/royalty-free bed at low
level (the 3goodai review: background music too loud).

| # | Time | Criterion | Picture | Narration (draft) |
|---|---|---|---|---|
| 1 | 0:00-0:12 | hook | Black, one line of policy text appears and highlights: `allow vsigd_t self:ability { mem_phys:0xfed00000-0xfed00fff };` then title "privdrift: least-privilege CI gate for QNX 8.0" | "This one line lets a QNX service map hardware registers. In a re-learned policy it hides among hundreds of lines that look the same. privdrift finds it before it merges." |
| 2 | 0:12-0:30 | Technological Implementation | Screen recording: `vm/build_image.py open` running `mkqnximage`; QEMU serial console booting QNX 8.0 in WSL; `ssh` prompt on the target; `pidin` showing `vsigd` | "Everything here runs on real QNX OS 8.0, in QEMU with KVM. privdrift builds the image with mkqnximage, boots it with secpolgenerate observing, and runs each test phase of the app over SSH: a resource manager serving vehicle signals over message passing." |
| 3 | 0:30-0:50 | Technological Implementation | Terminal: `privdrift capture ... --out run/v2` showing phases 01-start ... 04-stop; then `privdrift diff` on v2, report scrolls to the two CRITICAL rows; exit code `1` big on screen; overlay "13 blocking / 17 gained / 2 critical" | "Between phases it clears secpolgenerate, so every privilege is tied to the test that needed it. Then it compares by meaning. The feature branch: 13 blocking changes, two critical. The service maps the HPET, and the root login can now reach device memory through a type switch." |
| 4 | 0:50-1:10 | Technological Implementation | Split screen. Left: enforcing image console with `vsigd: resmgr_attach /dev/vsig-debug: Permission denied` and `mmap_device_memory HPET: Operation not permitted`. Right: the same two rows in the privdrift report, lines connect left to right. Then dashboard output `hpet_period_fs=0` | "Is it right? We asked the kernel. On an image that enforces the release policy, procnto refuses exactly the two privileges privdrift flagged at start. And the feature does not crash: it quietly reports zero. That is the bug that ships." |
| 5 | 1:10-1:25 | Technological Implementation | Terminal: `privdrift accept ... --out ...` with `secpolcompile accepted`; enforcing image with the accepted baseline runs all phases, report header `PASS` | "After review, accept writes the new baseline and compiles it with QNX's own secpolcompile. Enforced on QNX, every phase runs with no refusal." |
| 6 | 1:25-1:45 | Design | Shotcraft: GitHub pull request page with the sticky privdrift comment (verdict first, blocking table, folded details, the accept command), line annotations on the snapshot; then the README "Try it in one minute" block running in a plain terminal: PASS / FAIL / PASS | "It lives where review happens. A two-job workflow posts one pull-request comment: verdict first, blocking changes, and the exact command to accept them. And anyone can replay it in a minute, without QNX, from the captures in the repository." |
| 7 | 1:45-2:00 | Innovation + Design | Terminal: `privdrift explain demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*' --match "mem_phys granted"` (live with the key, one call; or `--recorded evidence/2026-12-02-explain/recorded-claude-haiku-5-5.json`, then the on-screen tag says "recorded run of claude-haiku-5-5"). Camera follows the HPET row: "What it allows" and "Risk" lines, then the suggested fix (move `mem_phys` to helper type `vsigd_init_t`); the label "verified: removes this blocking change ... and adds no new widening" highlights; the `diff` block shows `-    mem_phys:...` under `vsigd_t`. Overlay: "Whole branch: 13 of 13 fixes verified · US$0.016" | "For reviewers new to QNX, Claude explains each blocking change and proposes a fix. privdrift proves it: it re-runs the gate and secpolcompile on the edited policy. Thirteen of thirteen verified, under two cents." |
| 8 | 2:00-2:17 | Design + Technological Implementation | Table animation of the image-option case: `--cryptodev=yes` -> new `devcrypto_t`, `xprocess_query:41`; `--pathtrust=yes` -> `dhcpcd_t setuid:38`; each row ticks "kernel refused exactly this" | "The same gate reviews QNX's own services when the image changes. Turn on cryptodev or path trust, and privdrift names what the system now needs. The enforcing image refuses exactly those calls." |
| 9 | 2:17-2:37 | Potential Impact | Diagram: monolithic kernel (driver inside kernel, access implicit) vs QNX microkernel (driver as a process, access = policy grant `mem_phys`, `interrupt`, `io`); icons: car, factory, medical device | "On QNX, drivers are processes, so access to hardware is a grant you can review. That makes the security policy the real isolation boundary in the vehicles, factories and medical devices QNX runs. privdrift turns privilege creep across releases into a failed build." |
| 10 | 2:37-2:50 | Innovation | Quick cuts of the four real-system findings (gain_priv carry-over, root-via-nonroot, 100-line log, the CI host-key catch) as cards; end card: repo URL, "Apache-2.0", "QNX OS 8.0" | "Treating a QNX policy as a reviewed artifact, with escalation reach and phase attribution, surfaced four behaviours you only meet on the real system. privdrift: least privilege that stays least." |

## Shots to record (all from the repo, real runs)

1. `python vm/build_image.py open --secpol open ...` and `vm/run-qemu.sh vm/images/open 2222 start` in WSL, with the serial console visible (scene 2).
2. `privdrift capture` of `demo/vsig/phases-v2.txt` and `privdrift diff` on it (scene 3).
3. Enforcing image under the 1.0 baseline: console stderr lines and dashboard output (scene 4; strings already in `evidence/2026-11-05-enforce/`).
4. `privdrift accept` with the SDP sourced, then the enforcing run under the accepted baseline (scene 5).
5. The README quick start in a fresh clone (scene 6).
6. A PR comment page: either the workflow on a private GitHub repo with a self-hosted runner (needs the owner's approval, brief step 3) or `evidence/2026-11-05-ci/v2/gate/summary.md` rendered as a GitHub comment mock with the real content (scene 6; mark nothing as live GitHub if it is not).
7. `privdrift explain ... --match "mem_phys granted"` on the v2 captures, terminal wide enough that the verified label fits on two lines; a live run costs about US$0.001 and is logged with `--usage-log notes/explain-api-usage.csv`; otherwise replay the recorded Haiku run and keep its "recorded run" tag in frame (scene 7).

## Checks before export

- Total under 2:55; every on-screen number matches the source table.
- Captions burned in (judges may watch muted).
- No QNX or BlackBerry logo files used unless the brand rules allow it; the text "QNX" in terminal output is fine.
- Narration listened through once at full length for TTS fillers and mispronunciations (`secpol`, `procnto` = "proc-N-T-O", `HPET`).
