# privdrift architecture

This document describes how privdrift is built: the problem it solves, its
components and data flow, the command-line contract, how it runs against QNX
OS 8.0 (in QEMU or on a board), how it runs in CI, how it is tested, and what
it does not do. The [README](../README.md) has the quick start and the results;
[policy-feasibility.md](../policy-feasibility.md) has the QNX facts the design
rests on.

## 1. Purpose and problem

QNX OS 8.0 can confine every process to a security type (`secpol`).
`secpolgenerate` learns the rules a system needs by watching it run, and
`secpolcompile` turns policy text into the binary the kernel loads. None of the
SDP tools answers the question a reviewer has at merge time: **what does this
branch need that the reviewed release did not?** `secpol` dumps, filters and
validates a single compiled policy but has no compare option, and a re-learned
policy is hundreds of lines that look like the old one.

privdrift is a host-side tool that turns that question into a merge check:

* **capture** what each test phase needs on a QNX target running
  `secpolgenerate`;
* **diff** the observed privileges against the reviewed baseline policy *by
  meaning*, rank each widening and tie it to the phase that needed it;
* **gate** with an exit code (and a PR report);
* **accept** the reviewed changes into a new baseline that `secpolcompile`
  accepts;
* optionally **explain** each blocking change in plain language, with a fix
  that privdrift itself verifies (a language model may write the text; it
  never decides the verdict).

## 2. Components and data flow

```mermaid
flowchart LR
    subgraph Target["QNX OS 8.0 target (QEMU or board)"]
        SPG["secpolgenerate<br/>/dev/secpolgenerate/policy<br/>/dev/secpolgenerate/errors"]
        APP["application under test<br/>(e.g. demo/vsig)"]
        APP -- "kernel trace of privilege use" --> SPG
    end

    subgraph Host["host (Python 3.10+, standard library only)"]
        CAP["capture.py<br/>run phases over a shell command (ssh)"]
        SNAP[("per-phase snapshots<br/>&lt;out&gt;/&lt;phase&gt;/policy.txt, errors.txt, ...")]
        BASE[("reviewed baseline<br/>*.policy in the repository")]
        PARSE["policy.py<br/>parser"]
        MODEL["model.py<br/>effective-permission model"]
        DIFF["diff.py + catalog.py<br/>semantic diff, tiers, gate"]
        ATTR["attribute.py<br/>change -> phase + snapshot line"]
        DEN["denials.py<br/>refused vs other unsuccessful calls"]
        REP["report.py<br/>Markdown / JSON / GitHub annotations"]
        EMIT["emit.py<br/>canonical policy text"]
        EXP["explain.py<br/>explanations + verified fixes"]
        SPC["secpolcompile<br/>(QNX SDP, optional)"]
    end

    CAP -- "secpolgenerate -C clear used / errors,<br/>run phase, cat snapshots" --> Target
    CAP --> SNAP
    SNAP --> PARSE
    BASE --> PARSE
    PARSE --> MODEL --> DIFF --> ATTR --> REP
    SNAP --> DEN --> REP
    DIFF --> EXP --> REP
    EXP -. "proves edits" .-> SPC
    MODEL -- "accept: baseline + observed" --> EMIT --> SPC
```

The flow of one review:

1. `privdrift capture` connects to the target through any command prefix that
   runs a shell command there (normally `ssh`). For each phase it clears what
   `secpolgenerate` has observed, runs the phase command, waits a settle time,
   and copies `/dev/secpolgenerate/policy` and `/dev/secpolgenerate/errors`
   back. With `--boot` it first saves everything observed since power-on as
   phase `00-boot`.
2. `privdrift diff` parses the baseline and every snapshot, builds an
   effective-permission model of each, takes the union of the phase models as
   "observed", and compares the two models.
3. Each difference becomes a `Change` with a tier. Widening changes at or above
   `--fail-on` are blocking. Each change is attributed to the phase(s) whose
   snapshot contains it and to the snapshot line that shows it.
4. The report is written as Markdown (verdict and blocking changes first, the
   rest folded, ending with the `accept` command), JSON, or GitHub annotations
   plus job summary. The exit code carries the verdict.
5. After human review, `privdrift accept` merges the observed privileges into
   the baseline, writes canonical policy text and runs `secpolcompile` on it
   when the SDP is available.

### Snapshot layout written by `capture`

```
<out>/
  00-boot/          (only with --boot)
  01-start/
    command.txt     the phase command
    stdout.txt      its output on the target
    stderr.txt
    exit_code
    policy.txt      /dev/secpolgenerate/policy after the phase
    errors.txt      /dev/secpolgenerate/errors after the phase
  02-.../
```

Phase directories are read in lexical order. The CI job also stores the QEMU
console log as `boot-console.txt`. The `evidence/` tree keeps snapshots in
this exact layout, which is what makes the tool replayable without QNX.

## 3. Modules

All code is in the `privdrift/` package and uses only the Python standard
library.

| Module | Responsibility |
|---|---|
| `cli.py` | Argument parsing for `capture`, `diff`, `explain`, `accept`; loads baseline and observed models; checks `--types` patterns; runs `secpolcompile` on accepted baselines; maps outcomes to exit codes. |
| `capture.py` | Phase file parsing (`name: command` per line, `#` comments, `00-boot` reserved); `Target` wraps the remote command prefix; waits for the target (`--wait`), clears `secpolgenerate` between phases and saves the snapshot files. |
| `policy.py` | Tokenizer and parser for the QNX 8.0 policy language as written by `secpolgenerate` and described in the System Security Guide: `type`, `attribute`, `allow ... self:ability`, `allow_attach`, `allow_link`, `derive_type`, channel rules, spawn-type rules, ranges and ability declarations. Anything not modelled is kept as an `Opaque` statement with its source line. |
| `model.py` | Effective-permission model per type (`TypeGrants`): abilities as value sets (numeric intervals or type names) split into root and non-root scope, attach and link paths, derived types, channel rules. Implements the QNX semantics (an ability block without `nonroot` grants root only; a `nonroot` block grants both; attributes and `default_rules` expand to their types). Provides `union_models`, `filter_model` and `reachable_types` (the `settypeid` / spawn-type chains a type can follow). |
| `catalog.py` | What each QNX 8.0 ability does (summarised from the Abilities table of the System Security Guide), whether QNX marks it privileged, and privdrift's review tier for it: `critical`, `elevated` or `routine`. |
| `diff.py` | Compares two models and produces `Change` records: abilities and subranges by scope, attach/link paths, types added/removed, dynamic defaults, opaque statements (tier `unknown`, shown as `UNANALYZED`), and escalation paths (`reach_gained`, `reach_widened`) through type switches. Tier adjustments: root IDs including 0 and `chroot` subrange 1 become critical; broad attach paths and system library links become critical. `scope_changes` applies `--types`; `gate` selects the blocking changes. |
| `attribute.py` | Loads phase snapshots, detects snapshots from an enforcing image (header "represents policy updates"), and attributes each change to the phase(s) and snapshot line where it appears. |
| `denials.py` | Parses `errors.txt`. A failed call for which `secpolgenerate` suggested a rule is a refusal by the policy; a failed call without a suggested rule (for example a missing device node) is listed separately and never blocks. Refusals are taken from the suggested rules, because the errors log keeps only its last 100 lines. |
| `report.py` | Markdown report (with a hidden marker so CI can update its own PR comment), JSON report, and GitHub Actions `::error`/`::warning` annotations pointing at snapshot lines. |
| `emit.py` | Writes a model back as canonical, sorted policy text that `secpolcompile` accepts; opaque statements are reproduced verbatim; root blocks repeat the non-root grants (see Known limitations). |
| `explain.py` | Plain-language explanation and suggested fix for each blocking change. Backends: Anthropic Messages API, any OpenAI-compatible `/chat/completions` server, a recorded run (`--recorded`), or offline text from `catalog.py`. The `Prover` applies each proposed edit to a copy of the observed model and re-runs model, diff and gate (and `secpolcompile` when available); only a fix that removes the change and adds no new widening is shown as verified. Rejected fixes go back to the model with the reason, up to `--attempts`. |

Supporting code outside the package:

| Path | Role |
|---|---|
| `demo/vsig/` | Demo resource manager `/dev/vsig` (C, `qcc`): message passing, `resmgr_attach`, transition to a derived run type; v2 adds HPET `mmap_device_memory`, a debug node and an upload helper. Phase files and baseline policies. |
| `vm/build_image.py` | Wrapper around `mkqnximage` that builds a QEMU x86_64 image with `--secpol open` (observe only) or `develop` (enforce a given policy), installs the demo binaries, and creates SSH host keys on the host. |
| `vm/run-qemu.sh` | Boots an image headless in QEMU with user-mode networking and an SSH port forward (`start`, `stop`, `status`); uses KVM when `/dev/kvm` is writable. |
| `vm/snippets/` | `mkqnximage` snippets that add the demo to the image. |
| `ci/run_local.py` | Runs jobs of a GitHub Actions workflow on a workstation (fresh copy of the tree per job, emulated checkout / setup-python / artifacts), keeping logs, job summary and annotations. |
| `evidence/` | Outputs captured from QNX 8.0 in QEMU: boot policies, phase snapshots, enforcing runs, image-option runs, local CI runs, recorded explain runs. |

## 4. Comparison semantics

The diff compares what each type is *able to do*, not policy text:

* **Abilities and subranges**, separately for root and non-root scope. Ranges
  from several rules are merged; a widening reports only the added part (for
  example `mem_phys +0xfed00000-0xfed00fff`).
* **Attach and link paths** (`allow_attach`, `allow_link`).
* **Types and derived types** that appear or disappear.
* **Channel rules** (`channel_connect` targets).
* **Escalation paths.** If type A can switch (`settypeid`, spawn types) to
  type B, A can obtain B's privileges. privdrift reports when A can newly
  reach B (`reach_gained`) and when an existing path now yields more because
  B gained privileges (`reach_widened`). Transitive paths are folded onto the
  nearest hop and list the other source types.
* **Opaque statements** that the parser does not model are compared as text
  and ranked `unknown` (`UNANALYZED`), which blocks at every `--fail-on`
  level: nothing unmodelled is treated as safe.

The comparison always runs on the whole policy. `--types` only filters what is
reported, and keeps escalation paths into the selected types and the
`gain_priv` rules of types that can switch into them, because those are what
`secpolcompile` checks.

Snapshots from an enforcing image list only the rules the loaded policy lacked;
privdrift detects this from the snapshot header and unions the baseline with
them before comparing.

## 5. Command-line interface and exit codes

```
privdrift capture --target CMD [--boot] [--phases FILE] --out DIR
                  [--wait S] [--settle S] [--timeout S]
privdrift diff BASELINE [OBSERVED] [--phases DIR] [--types GLOB...]
               [--fail-on critical|elevated|any] [--denials report|fail]
               [--format md|json] [--out FILE] [--github] [--explain ...]
privdrift accept BASELINE [OBSERVED] [--phases DIR] [--types GLOB...] --out FILE
privdrift explain BASELINE [OBSERVED] [--phases DIR] [--types GLOB...] [--format md|json] [--out FILE]
                  [--model NAME] [--llm-url URL] [--offline] [--recorded FILE] [--record FILE]
                  [--match TEXT] [--attempts N] [--usage-log CSV] [--max-cost USD]
```

`python -m privdrift` is equivalent to the installed `privdrift` command.

Exit status:

| Code | `diff` | `explain` | `accept` | `capture` |
|---|---|---|---|---|
| 0 | no blocking change (and, with `--denials fail`, no refused call) | no blocking change | baseline written (and compiled, if `secpolcompile` was found) | all phases captured |
| 1 | blocking privilege widening, or with `--denials fail` a call the policy refused | blocking changes exist | not used | not used |
| 2 | usage, parse or I/O error | same | usage or parse error, or `secpolcompile` rejected the written baseline | target unreachable, no `secpolgenerate`, bad phase file |

**`--types` that matches nothing is exit 2.** If a `--types` pattern matches
no security type in either the baseline or the observed policy, `diff`,
`explain` and `accept` stop with exit 2 and a message. Without this check, a
typo, or quotes kept by the shell (`cmd.exe` passes `'vsig*'` with the
quotes), would scope the report to nothing and let the gate pass.

`--fail-on` selects which tiers block: `critical` (critical and unanalyzed),
`elevated` (the default: critical, elevated and unanalyzed) or `any` (every
widening). New type declarations alone never block; their privileges do.

The explanation options never change the verdict or the exit code. With no
API key and no `--offline`/`--llm-url`/`--recorded`, `--explain` prints one
notice and uses offline text.

## 6. Running against QNX

### Dependencies

| Task | Needs |
|---|---|
| `diff`, `accept`, `explain --offline/--recorded`, tests | Python 3.10+ only |
| compile-check accepted baselines and proven fixes | QNX SDP 8.0 `secpolcompile`, found via `QNX_HOST` or `PATH` (otherwise skipped with a message) |
| build the demo | QNX SDP 8.0 `qcc -Vgcc_ntox86_64` (`make -C demo/vsig`) |
| build images | QNX SDP 8.0 `mkqnximage` with the security policy packages that provide `secpolgenerate` |
| boot images | Linux host or WSL 2 with `qemu-system-x86_64` (KVM if available) |
| `capture` | a target reachable by a shell command prefix (ssh) whose image runs `secpolgenerate` |
| `ci/run_local.py` | PyYAML, git, bash |

### In QEMU

1. Source the SDP environment and build the demo.
2. `python vm/build_image.py <name> --secpol open --ssh-ident <key>.pub`
   builds an image in which `secpolgenerate` observes everything and nothing
   is restricted. Further `mkqnximage` options (for example
   `-- --cryptodev=yes`) change the image itself, which is how the
   image-option evidence was produced.
3. `vm/run-qemu.sh vm/images/<name> <port> start` boots it headless with
   `127.0.0.1:<port>` forwarded to the guest's SSH port.
4. `privdrift capture --target "ssh ... -p <port> root@127.0.0.1" --phases
   <file> --out <dir>` captures the phases; `--wait` covers boot time.
5. Optionally build a `--secpol develop --policy <baseline>` image to confirm
   that the kernel refuses exactly what privdrift flagged; capture from it and
   gate with `--denials fail`.

On a Windows host, QEMU runs inside WSL, and the README notes that WSL's `ssh`
should be used for the forwarded port.

### On a board

`capture` only needs a command prefix that runs a shell command on the
target, so a board works the same way, provided its image runs
`secpolgenerate` (`mkqnximage --secpol=open` or an equivalent build) and the
phase commands exist on it. The recorded evidence in this repository was
captured in QEMU; no board run is included.

## 7. CI

### `.github/workflows/privdrift.yml` (the merge gate)

```mermaid
flowchart LR
    PR["pull request<br/>(same repository)"] --> C
    subgraph C["job capture: self-hosted runner<br/>[self-hosted, linux, x64, qnx]"]
        C1["make -C demo/vsig"] --> C2["vm/build_image.py ci-open --secpol open"]
        C2 --> C3["vm/run-qemu.sh ... start"]
        C3 --> C4["privdrift capture --wait 300 --boot --phases $PHASES"]
        C4 --> C5["stop QEMU, upload artifact privdrift-captures"]
    end
    C --> G
    subgraph G["job gate: ubuntu-latest, Python 3.12"]
        G1["download captures"] --> G2["privdrift diff $BASELINE --phases captures<br/>--types $TYPES --denials fail --github"]
        G2 --> G3["create or update one PR comment"]
    end
```

* `capture` runs on a self-hosted runner with the QNX SDP and QEMU. Its
  settings come from the runner's environment, with defaults in the workflow:
  `QNX_SDP` (SDP install directory), `SSH_KEY`, `PORT`, `QEMU` (start/stop
  command) and `TARGET` (command prefix to reach the image). Pull requests
  from forks skip this job, so code from outside the repository never runs on
  the runner; a maintainer pushes such a branch to the repository to gate it.
* `gate` needs only Python. It fails the check on any blocking change or
  refused call, writes annotations on the snapshot lines, appends the report
  to the job summary, and keeps a single PR comment (found by the hidden
  `<!-- privdrift-report -->` marker) updated on every push.
* Workflow-level variables: `BASELINE` (the reviewed policy in the
  repository), `PHASES` (the phase file) and `TYPES` (report scope).

The workflow has been run end to end on a workstation with
`ci/run_local.py`, building and booting a new image per run
(`evidence/2026-11-05-ci/`): release 1.0 passes, the feature branch fails with
the same 13 blocking changes as the first capture. On GitHub, the `capture`
job only runs when a matching self-hosted runner is registered and online.

### `.github/workflows/tests.yml`

Runs on every push and pull request on `ubuntu-latest` with Python 3.10 and
3.12: installs the package with `pip install ".[test]"`, runs `pytest`, and
replays the README quick start with the installed command (v1 must pass, v2
must fail).

## 8. Test strategy

The suite (`python -m pytest`) runs against real QNX output, not synthetic
fixtures: the policies and snapshots in `evidence/` were captured from QNX
8.0 in QEMU.

| Test file | Covers |
|---|---|
| `test_policy.py` | Parser coverage of the open image's boot policy (no opaque statements), language constructs, errors. |
| `test_diff.py` | Semantic diff, scopes, tiers, escalation paths, gate levels. |
| `test_real_vsig.py` | The vsig demo: v1 passes; v2 reports the expected blocking changes, tiers and phases. |
| `test_enforce.py` | Enforcing-image snapshots: delta detection, refusals, `--denials fail`, the accepted baseline running clean. |
| `test_configs.py` | QNX's own services under image options (`--cryptodev`, `--pathtrust`, `--qtd`) and boot-policy repeatability. |
| `test_report.py` | Markdown, JSON and annotation output. |
| `test_ci.py` | The local CI runs in `evidence/2026-11-05-ci/`: release passes, branch blocked with the same findings, the missing-host-keys case, no key material or home paths in the evidence. |
| `test_run_local.py` | The local workflow runner (`ci/run_local.py`): steps, `if:` conditions, summaries. |
| `test_quickstart.py` | Runs the README quick-start commands exactly as written. |
| `test_explain.py` | Answer validation, the prover (verified and rejected fixes), recorded replay, offline mode. |
| `test_secpolcompile.py` | Accepted baselines compile with `secpolcompile`. |

Tests that need `secpolcompile` locate it through `QNX_HOST` and are skipped
without the SDP; the local-runner tests that need git and bash are skipped
without them. Live capture is not part of the automated suite: it needs a
QNX target, and is exercised by the `privdrift.yml` workflow and recorded in
`evidence/`.

## 9. Security and trust boundaries

* The gate verdict and exit code are computed only by privdrift's own model;
  the language model in `explain` can neither pass nor fail a change.
* The model receives only structured diff fields, never source code. Names
  and paths from the system under test are passed as quoted data inside tags
  declared untrusted; every answer must match a JSON schema, and model text is
  escaped before it goes into Markdown. A fix is shown only when the prover
  verified it.
* The self-hosted `capture` job does not run for fork pull requests.
* API keys are read from the environment (`PRIVDRIFT_ANTHROPIC_KEY` or
  `ANTHROPIC_API_KEY`, `PRIVDRIFT_LLM_KEY`); `--max-cost` caps spend.

## 10. Known limitations

* **Observation is not proof of need.** `secpolgenerate` records what the
  test phases exercised. A privilege the phases did not exercise is not proven
  unnecessary; privdrift lists such privileges for information and never
  removes them automatically. Coverage of the gate is the coverage of the
  phase files.
* **Not a certification.** A static comparison of policies does not certify
  that a system is secure; it shows what changed and ranks it.
* **Tiers are privdrift's judgement**, based on the QNX Abilities table plus
  a few rules (root IDs, `chroot`, broad attach paths, system library links).
  Projects may need a stricter `--fail-on`.
* **Unmodelled statements** (for example `mount_point`) are only compared as
  text and always block, which can be noisy but is never silent.
* **Canonical output.** `accept` writes sorted, one-rule-per-item policy text,
  not the original layout, and repeats non-root grants in root blocks
  (procnto allows the shorter form, but `secpolgenerate` on top of it reports
  those root uses as missing).
* **`/dev/secpolgenerate/errors` keeps only its last 100 lines**, so a log
  line may be gone; refusals are still reported from the suggested rules,
  marked `(log line not kept)`.
* **Capture is per run.** Timing-dependent or rarely taken paths may need
  several phases or runs; the `--settle` delay lets trace events reach
  `secpolgenerate` before the snapshot is read.
* **Targets and hosts tested.** Evidence is from QNX OS 8.0 x86_64 in QEMU
  (KVM inside WSL 2). Boards and other architectures are expected to work
  through the same `--target` interface but are not covered by the recorded
  evidence. `vm/run-qemu.sh` needs a Linux or WSL shell.
* **Self-hosted runner required** for the `capture` job; the `gate` job and
  the test suite run on GitHub-hosted runners.
