# AI explain: status (brief-pool-qnx-ai-explain-2026-12-02)

## What was built

- `privdrift explain BASELINE [OBSERVED] ...` and `privdrift diff ... --explain`
  (`privdrift/explain.py`, `privdrift/cli.py`, `privdrift/report.py`).
- For every blocking change: what it allows, risk if the process is
  compromised, why it probably appeared (phase + snapshot line), and a fix
  (narrow the subrange / drop the grant / move to a separate helper type /
  code change) with concrete policy edits.
- The model sees only structured diff fields (`facts()`): change, type, item,
  tier, summary, values added (hex for address abilities), the ability's
  catalog meaning, needed-by phases, seen-at line. Never source code.
- Output: JSON schema sent to the API as structured output and re-checked
  locally (`validate()`); failing answers are dropped and replaced by the
  offline text.
- AI proposes, privdrift proves (`Prover.prove`): edits are applied to a copy
  of the observed model, then model + diff + gate are re-run, plus
  `secpolcompile` when `QNX_HOST` points at the SDP. Label
  "verified: removes this blocking change and adds no new widening" or
  "rejected: <reason>". Only verified fixes are shown as fixes. The gate
  verdict and the exit code are computed before and independently of this.
- Backends: Anthropic (stdlib HTTP; key PRIVDRIFT_ANTHROPIC_KEY, else
  ANTHROPIC_API_KEY; default claude-haiku-5-5, `--model claude-sonnet-5-5`),
  OpenAI-compatible `--llm-url` (key PRIVDRIFT_LLM_KEY, optional),
  `--offline` (catalog text + deterministic fixes), `--recorded` replay.
  A missing key prints one notice line and uses offline; exit codes stay
  the same.
- Report: a folded "Explanation and suggested fix: N of M fixes verified
  (written by ..., verified by privdrift)" section right under the blocking
  table, marked model-written; JSON adds `explanation_meta` + `explanations`.
- Prompt injection: names, paths and values are quoted data in tags that the
  system prompt declares untrusted; strict schema with length limits and
  edit names/values restricted to policy-name characters; model text is
  escaped (`<`, `|`, `[`, `]`) before going into Markdown. Covered in the README.

## Design changes beyond the brief, and why

1. **Several coordinated edits per fix (1-4), not one.** First live Haiku run
   with a single edit verified only 9 of 13: removing `mem_phys` from
   `user_root_t`'s `gain_priv` alone is refused by `secpolcompile`, because
   root can still switch into `vsigd_t`. The gain_priv and the switch must go
   together. With edit lists: 13 of 13.
2. **Repair loop.** A rejected proposal goes back to the model with its own
   edits and privdrift's reason (`--attempts`, default 3). In the final
   Haiku run 4 of 17 proposals were rejected and each of those changes was
   then fixed and verified.
3. **gain_priv pre-check that mirrors secpolcompile.** Replays without the
   SDP reach the same verdicts (recorded replay without QNX_HOST: 13 of 13,
   same as with secpolcompile), and the rejection reason is specific enough
   for the model to act on.
4. **Unified diff of the checked policy** under every verified fix (the
   `emit_policy` output for observed vs edited copy), so the reviewer sees
   the exact file that was compiled, not a paraphrase.
5. **"Also takes away from the accepted baseline" warning** when a fix
   removes something the baseline already granted (the reviewer must check
   the program still needs none of it), and **"Also clears: N other blocking
   changes"**.
6. **Move-to-helper label says where the grant went** ("the moved grant sits
   only on the new helper type X, which no existing type can switch to, and
   is reviewed as that type's own grant"); a move into an existing type, or
   into a type something can switch to, is rejected as a widening.
7. **Spend cap read from the usage log** (`--max-cost`, counts earlier calls
   in the CSV), estimated before each call; `--usage-log` CSV per call.
8. **Zero new dependencies** (urllib), so `pip install .` and the no-QNX
   quick start are unchanged.
9. `--match` explains a subset, while "also clears" still counts against all
   blocking changes.
10. Hardening from the verifier round: Markdown links/images in model text
   are escaped; `<` in quoted data becomes `\u003c` so a path cannot close a tag;
   any failure on the model path (including a non-JSON 200 reply, which
   used to give exit 2) falls back to offline text with the gate's exit code.

## Runs (demo/vsig v2: 13 blocking, 2 critical; QNX_HOST set, secpolcompile ran)

| Run | Verified | Calls | Tokens in/out | Cost (list price) | File |
|---|---|---|---|---|---|
| claude-haiku-5-5 | 13 of 13 | 17 | 49606 / 22447 | US$0.016184 | `evidence/2026-12-02-explain/explain-v2-claude-haiku-5-5.json` |
| claude-sonnet-5-5 | 12 of 13 | 17 | 49339 / 10344 | US$0.202118 | `evidence/2026-12-02-explain/explain-v2-claude-sonnet-5-5.json` |
| offline (no model) | 8 of 13 | 0 | - | 0 | `privdrift explain ... --offline` |

Sonnet's unfixed change (`vsigd_t` can now become `vsigd_t__run__upload`) is
shown with its last rejection reason only. Recorded cache committed:
`recorded-claude-haiku-5-5.json` (+ Sonnet). Replays:
`report-v2-explain.md` (diff --explain), `explain-v2-hpet.md` (HPET row).

## API cost

`notes/explain-api-usage.csv`: 53 calls, total **US$0.234662** (1 probe call,
18-call first Haiku run with the single-edit schema, 17 Haiku, 17 Sonnet).
Cap US$3.00. Key read from the User env var at run time inside the same
PowerShell process; never written to any file (key-prefix checks before each
commit).

## Tests

65 passed before -> 92 passed after (`py -3.12 -m pytest -q`; 27 new in
`tests/test_explain.py`: mocked backend verified/rejected with feedback,
6 schema drops, markup injection, spend cap, Anthropic and OpenAI request
shapes, prover verified/rejected/move/gain_priv cases, secpolcompile,
offline, missing-key exit codes 1 and 0 with one notice line, diff
--explain JSON, recorded replay, no live links/images from model text,
names cannot close the data tags, unreadable server reply keeps exit 1). README quick start still 0, 1, 1, 0, 0
(`tests/test_quickstart.py` passes; the explain commands are in separate
blocks, not in the quick-start sh block).

## HPET row sample (recorded Haiku run, secpolcompile ran)

```
#### CRITICAL `vsigd_t`: mem_phys granted (root and non-root): +0xfed00000-0xfed00fff; map physical memory / device registers

- What it allows: Lets the vsigd server map a fixed hardware register block (one 4 KB page at
  0xfed00000) directly into its memory, so it can read and write device registers. It also applies
  to the non-root part of the server, not just the root part.
- Risk if the process is compromised: An attacker who takes over vsigd could read or change the
  device's control registers directly, bypassing the operating system's normal access checks. ...
- Why it appeared: The 01-start test phase needs this register mapping during startup, and the
  grant was added to vsigd_t itself in that phase's policy at line 206.
- Suggested fix (verified: removes this blocking change from vsigd_t and adds no new widening; the
  moved grant sits only on the new helper type vsigd_init_t, which no existing type can switch to,
  and is reviewed as that type's own grant): Move the register-mapping right out of the
  long-running vsigd_t into a separate startup-only type, so the server itself no longer holds it.
- Also clears: 1 other blocking change   (the user_root_t -> vsigd_t mem_phys reach)

+type vsigd_init_t;
+allow vsigd_init_t self:ability { nonroot  mem_phys:4275044352-4275048447 };
+allow vsigd_init_t self:ability { mem_phys:4275044352-4275048447 };
-    mem_phys:4275044352-4275048447      (twice, both vsigd_t blocks)
```

## Documents

- README: section "Explanation and suggested fix: AI proposes, privdrift
  proves" (feature, numbers, recorded replay block + sample, live runs with
  key / local model / offline, prompt-injection note); Commands; Layout.
- submission/devpost-text.md: AI paragraph in "What it does", build bullet,
  accomplishment bullet, test count 92, Built with, 7 source rows, updated
  "Not claimed" line. Verifier report: `submission/查核-ai-explain-2026-12-02.md`.
- submission/video-plan.md: scene 7 (1:45-2:00, 15 s) `privdrift explain`
  on the HPET row with the verified label; other scenes trimmed; total 2:50.

## Commits (main, not pushed)

- `fed4c0b` privdrift explain: code (`privdrift/explain.py`, `cli.py`,
  `report.py`), `tests/test_explain.py`, `evidence/2026-12-02-explain/`,
  `notes/explain-api-usage.csv`.
- `63d136e` docs: README section, Devpost AI paragraph and source rows,
  video scene 7, verifier report, this status file.
- This file's final update (commits list and done line) is committed
  separately after it.

AI-EXPLAIN-DONE 2026-12-02T18:14
