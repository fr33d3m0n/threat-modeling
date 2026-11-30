<!-- Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause -->

# STRIDE v3.3.0 (`20261130b`) — Architecture, Tri-Host Task-List Mirror, and End-to-End Hardening Design

**Version**: `3.3.0 (20261130b)`
**Status**: Implemented & Verified (`58/58` pytest checks pass across all 5 suites incl. sealed `holdout_v330b`, `dsx` rules `AR-101..104` `1.0`, bounded MC/FTA, and Codex + Cursor post-fix verification)
**Primary Reference**: `HOST-TASK-LIST-MIRROR-GUIDE.md` (P14 v4 tri-host task-list mirror specification, `/mz` reference pattern)
**Upstream Design Docs**: [SKILL-ARCHITECTURE-DESIGN.md](./SKILL-ARCHITECTURE-DESIGN.md), `docs/CODEX-CLAUDE-COMPAT.md` (dev reference), `docs/COMPAT-UPGRADE-DESIGN.md` (dev reference)

---

## 1. Executive Summary & First-Principles Alignment

### 1.1 Core Goals of STRIDE Threat Modeling
The STRIDE Threat Modeling Skill delivers **code-first, evidence-backed security risk assessment** through an 8-phase deterministic pipeline (`P1` Project Understanding -> `P2` Call Flow & DFD Analysis -> `P3` Trust Boundary Evaluation -> `P4` Security Design Review -> `P5` STRIDE Threat Analysis -> `P6` Risk Validation -> `P7` Mitigation Planning -> `P8` Report Generation, plus optional `P8R` Detailed Per-VR Analysis).

From first principles, the architecture must uphold four non-negotiable invariants:
1. **Single Authoritative State (No Shadow Truth)**: Execution telemetry, host task UI views, and human-readable reports NEVER mutate or override YAML phase contracts (`data/P{N}_*.yaml`), session cursors (`_session.yaml`), or the TESM queue (`task_queue.yaml`).
2. **Deterministic Gate Enforcement**: No phase transition (`Pn -> Pn+1`) may advance if validation is `blocking` or `error`, and count conservation (`P5.total = verified + theoretical + pending + excluded`) and element coverage (`P2 -> P5 -> P6 -> P8`) must be mathematically exact.
3. **Host-Neutral Portability**: The same `SKILL.md` and `WORKFLOW.md` must execute faithfully across **Claude Code** (`TaskCreate`/`TaskUpdate`/`TaskList` or `TodoWrite`, deferred `ToolSearch`, 20k compaction window), **Codex CLI** (`update_plan`, Plan-mode rejection), and **Antigravity CLI (`agy`)** (`update_steps` with 3-12 steps and 2-6 plain-word titles, 46,080-byte single-read cap), plus headless/no-tool runtimes without erroring or stalling.
4. **Fail-Closed Security Boundaries**: Path resolution, session IDs, YAML parsing, hook JSON emission, SQLite queries, and HTML report rendering must treat all inputs and cross-host payloads as untrusted.

### 1.2 Summary of v3.3.0 (`20261130b`) Upgrades
- **Three-Authority CQRS + Hierarchical Dual-FSM + Modular `scripts/stride_lib/`**: Added [`scripts/task_state.py`](../scripts/task_state.py) (TESM `S1-THINKING` -> `S2-PLANNING` -> `S3-EXECUTING` -> `S4-REFLECTING`) backed by 9 cohesive modules in [`scripts/stride_lib/`](../scripts/stride_lib), auto-seeded cleanly from `phase_data.py --init [--detailed]`, with `accepted_payload_sha256` replay tracking, coupled `--reopen`/`--p8r-open`/`--p8r-finalize`, `LOCK_ORDER_HIERARCHY` (`meta -> session -> queue`), and tri-host TUI projection ("Task Surface Sync" + "Host task list").
- **Prompt & Context Engineering (`B-081` + Compaction + `46,080` Read Cap)**: Eliminated `${SKILL_PATH:-$CLAUDE_SKILL_DIR}` across all markdown files in favor of `${CLAUDE_SKILL_DIR}`, compacted [`SKILL.md`](../SKILL.md) to `18,199` rendered chars on 40-char user paths (`18,208` Linux path, both `< 19,851` Claude compaction cut), documented the `46,080`-byte read-to-end invariant (`phases/P2-DFD-ANALYSIS.md` and `assets/contracts/data-model.yaml` exceed the cap), added `LA` (`Least Agency`) principle, and isolated all host task tool names inside conditional mirror sections.
- **Data, CLI & Security Hardening**: Resolved Dual-Output vs Option-C deadlock in [`scripts/phase_data.py`](../scripts/phase_data.py), gated `current_phase` advancement on non-blocking validation, removed silent P8/CP3 prose fallback (`PROSE_FALLBACK_REMOVED`), enforced P6 exclusion union (`active_excluded_overlap`), atomic YAML + `O_NOFOLLOW` bounded readers, pinned Mermaid `10.9.1` SRI + CSP + HTML/URI sanitizer, rebuilt `knowledge/security_kb.sqlite` (`974` CWE/FTS, `306` CAPEC->ATT&CK, `109/92/345` WSTG/MASTG/ASVS 5.0, `--kb-path`), and hardened POSIX [`skill_path.sh`](../skill_path.sh)/[`kb`](../kb).
- **Automated Verification Suite**: Added repo-level `pytest.ini`, `test/conftest.py`, `test/test_formal_properties.py` (`S1-S6`, `L1-L2`), `test/test_task_surface_sync.py`, `test/test_v330b_remediation.py`, and sealed holdout `test/holdout_v330b/test_holdout_v330b.py` in the development workspace.

---

## 2. Multi-Expert Panel Deliberation (13 Roles)

An independent blind multi-channel audit (`Lead`, `Codex gpt-6.2-astra` Round 1, Security KB Auditor, Prompt/Contract Auditor) identified 14 root defect clusters (`C-01`..`C-14`), including unique catches on `phase_data.py` validation non-gating (`C-02`), `verify_p5` `startswith` bypass & `verify_p8` denominator (`C-11`), and `phase_end_hook.sh` Anthropic `PostToolUse` drops (`C-09`). Thirteen specialized roles synthesized the optimal design:

| # | Expert Role | Core Architectural Decision | Key Constraint / Dissent Resolved |
|---|---|---|---|
| 1 | **Architect** | Three-Authority CQRS + Hierarchical Dual-FSM (`P1..P8[P8R]` outer phase x `S1..S4` TESM step). | Rejected generating TUI payloads from Python `--view`; Lead tailors fields per host schema. |
| 2 | **Coder** | Auto-seed `task_queue.yaml` on `phase_data.py --init [--detailed]`; standalone `_print_phase_entry`; unified `_unwrap_blocks()`. | Preserved legacy `NOTE (L3..L5)` and `mark_complete=False` contracts verified by `tmp_check/`. |
| 3 | **Cybersecurity** | CSP `<meta>` + allowlist HTML sanitizer + Mermaid `10.9.1` `strict` in HTML output; fail-closed `session_id`; F-09 `SKILL.md` gate on all `skill_path.sh` branches. | Future offline bundle of Mermaid JS noted as enhancement outside online CDN pinning. |
| 4 | **Pentester** | Explicitly classify `manage_task` (agy) and `TaskStop` (Claude) as non-checklist tools; fix `jq -n --arg` hook quoting; preserve `P5->P6->P8` accounting. | Prevented accidental background-task termination during mirror transitions. |
| 5 | **Data Scientist** | Enforce set-disjoint P6 threat accounting (no double-counting shared `threat_refs`), exact `p6_attack_chain_ids` denominators, and mutation-checked assertions. | Replaced naive list summation in `verify_p6_findings_coverage`. |
| 6 | **Database** | Treat YAML state as ACID records (`fcntl.flock` + `NamedTemporaryFile` + `os.replace` + cache invalidation + `_UniqueKeyLoader`); open SQLite read-only (`?mode=ro`); fix JSON array columns. | Full `Library/` rebuild for missing verification tables deferred to dedicated KB build pipeline; graceful JSON errors emitted at query time. |
| 7 | **Feature Eng & ML** | Lazy-load `SentenceTransformer`, add keyword fallback when `sklearn` is absent, guard zero-norm `NaN` in cosine search, fix `--ai-component` docs. | Guarantee deterministic zero-GPU CLI execution when optional ML deps are missing. |
| 8 | **Skill Expert** | P14 v4 + P15 (`B-081` `${CLAUDE_SKILL_DIR}`, top `Paths:` + `46,080`-byte clause, `After a compaction`, `S-Init a/b/c`, `< 19,851` rendered compaction budget). | Compacted verbose ASCII boxes into Markdown tables to achieve `+1,652`-char compaction headroom (`18,199` on 40-char paths / `18,208` Linux vs `19,851` cut). |
| 9 | **LLM Expert** | Resolve prompt contradictions (`Dual-Output` vs `--extract`; `S1..S4` naming); use present-continuous `activeForm` (`S3 executing: ...`). | Keep task identity text `T-NN [<session-id>] <description>` immutable across compactions. |
| 10 | **Agent Expert** | Enforce Single Writer (R13) across P2-P8 parallel sub-agents; host-neutral delegation; adopt **G-01** (`ToolSearch` deferred schema loading) & **G-02** (Plan-mode `update_plan` refusal). | Workers return findings/shards only; Lead writes all state & host mirror updates. |
| 11 | **Python** | Gate `current_phase` & `phases_completed` strictly on `validation_status not in ("blocking", "error")`; exit `1` on `BLOCKED`; support `Model`/`Agent` TB types and `P-001` IDs. | Aligned `PHASE_DEPENDENCIES[5]["requires"] = [2, 3, 4]` with Property S1. |
| 12 | **TypeScript / TUI** | Strict host schema mapping (`TaskCreate` vs `TodoWrite` vs `update_plan` single `in_progress` vs `update_steps` `done`/`skipped` `[3..12]`, `2-6` plain words). | **Dissent resolved**: rejected `BLOCKED -> failed` on `update_steps` because `failed` is terminal and hides the checklist; use `pending` + 1-sentence reason. |
| 13 | **Systems & Quality** | `pytest.ini` + `test/conftest.py` isolation; fixed `test_formal_properties.py`; added S5/S6 + 6 Appendix C tests + E2E tests + Codex Round 2 review. | Documented exclusion of 4 legacy v2.2.2 KB-build test files cleanly via `collect_ignore`. |

---

## 3. Target Architecture: Dual-FSM × TESM × Tri-Host Task-List Mirror

### 3.1 Three-Authority Data & Control Plane (CQRS)

```text
+-----------------------------------------------------------------------------------+
|                        AUTHORITY 1: DOMAIN FSM (phase_data.py)                    |
|  _session.yaml  |  _session_meta.yaml  |  data/P{1..8,P8R}_*.yaml  |  reports/*.md |
|  Owner of: Phase gates (P1..P8), CP1-CP3 count conservation, coverage, Dual-Output |
+-----------------------------------------+-----------------------------------------+
                                          | --init [--detailed] auto-seeds
                                          v
+-----------------------------------------------------------------------------------+
|                        AUTHORITY 2: TESM ENGINE (task_state.py)                   |
|                     Risk_Assessment_Report/.phase_working/{SID}/task_queue.yaml   |
|  Queue: T-01..T-08 (+ T-09 P8R if --detailed)  |  Step FSM: S1->S2->S3->S4        |
|  Properties: fcntl.flock + os.replace + _UniqueKeyLoader + DAG verification       |
+-----------------------------------------+-----------------------------------------+
                                          | Lead projects SAVED transitions only
          +-------------------------------+-------------------------------+
          v                               v                               v
+-------------------+         +-----------------------+       +-------------------------+
| Claude Code       |         | Codex CLI             |       | Antigravity CLI (agy)   |
| TaskCreate/Update |         | update_plan           |       | update_steps            |
| /List (+ToolSearch|         | (1 in_progress max;   |       | (3-12 steps; 2-6 plain  |
| deferred load) or |         | plan-mode refusal     |       | words; full-list replace|
| TodoWrite         |         | ends mirror cleanly)  |       | & user-turn re-send)    |
+-------------------+         +-----------------------+       +-------------------------+
   NON-AUTHORITATIVE VIEW: Never read back to drive phase transitions or domain state.
```

### 3.2 Hierarchical Dual-FSM State Mapping
Keeping the host checklist single-tier (`T-01..T-08`, or `T-01..T-09` with `--detailed`, strictly within `update_steps`'s `[3, 12]` bound) while preserving STRIDE's inner 4-Gate protocol (`THINKING -> PLANNING -> EXECUTING -> REFLECTING`):

| Layer | Identifier | Allowed States / Transitions | Persistence File |
|---|---|---|---|
| **Outer Phase Task** | `T-01..T-08` (`T-09` P8R) | `PENDING -> ACTIVE -> (BLOCKED) -> DONE / SKIPPED` along strict DAG (`T-0N` depends on `T-0{N-1}`) | `task_queue.yaml` + `_session.yaml` |
| **Inner Step Phase** | `S1-THINKING`, `S2-PLANNING`, `S3-EXECUTING`, `S4-REFLECTING` | Canonical phases per active `T-0N` (`LEGACY_PHASES` keeps `P1..P5`, `G1..G4` alias compat) | `task_queue.yaml` (`tasks[id].phase` + `history`) |

### 3.3 Tri-Host Adapter Contract & G-01/G-02 Integration
1. **Detection Priority**: Inspect current context tool definitions ONLY (never probe absent tools):
   - Deferred-tool support (**G-01**): If `TaskCreate`/`TaskUpdate`/`TaskList` are listed as deferred tools, call `ToolSearch` (`select:TaskCreate,TaskUpdate,TaskList`) before the first task call.
   - Complete **Task tools** (`TaskCreate` + `TaskUpdate` + `TaskList`), else replacement lists: `TodoWrite` (Claude), `update_plan` (Codex), or `update_steps` (`agy`).
   - Background-task managers (`manage_task`, `TaskStop`) are **explicitly excluded**.
2. **Saved-First & Update-Before-Dispatch**: Mirror only after `task_state.py` exits `0` (or `3` on `--set-phase`), and update the host list to `in_progress` *before* launching sub-agents or long commands.
3. **Host Mapping Table**:
   - **Claude Task tools**: Subject `T-NN [<session-id>] <description>`, line 1 description `TESM: <abs path>`, `activeForm` holds `S{1..4} <word>: ...`, `BLOCKED` stays `pending` with `"BLOCKED: <reason>"`.
   - **`TodoWrite` / `update_plan`**: Whole-list replacement; `update_plan` marks at most **one** `in_progress` step and degrades gracefully if Codex rejects `update_plan` in Plan mode (**G-02**).
   - **`update_steps` (`agy`)**: Active while queue size `in [3, 12]`; titles are **2-6 plain words** with no `T-NN`, IDs, or codes; `DONE -> done`, `SKIPPED -> skipped`, `BLOCKED -> pending` (+ 1-sentence message explanation).

---

## 4. Prompt & Context Engineering Guarantees

| Constraint | Measurement / Design | Enforcement Test |
|---|---|---|
| **Compaction Window (`< 20,000` chars)** | Rendered [`SKILL.md`](../SKILL.md) with 40-char user install path = `18,199` chars (`18,208` Linux path) vs `19,851`-char cut (`+1,652`-char margin); full `S-Init` + `Task Surface Sync` + `§1-§11` survive compaction intact | `test_compaction_window_contains_task_surface_sync` |
| **Antigravity `46,080`-byte Read Cap** | `phases/P2-DFD-ANALYSIS.md` (`47,585` B) and `assets/contracts/data-model.yaml` (`79,798` B) exceed `46,080` B -> mandatory `46,080 bytes` + `to its end` clause in top `Paths:` paragraph | `test_read_cap_clause_matches_file_sizes` |
| **B-081 Path Token Cleanliness** | Zero `${SKILL_PATH:-` fallbacks across `SKILL.md`, `WORKFLOW.md`, `phases/*.md`, `references/*.md`; `9` `${CLAUDE_SKILL_DIR}` anchors in `SKILL.md` (`>= 4`) | `test_path_anchor_count`, `test_no_broken_skill_path_fallback` |
| **Conditional Tool Isolation** | Zero host task tool names outside `SKILL.md` `## Task Surface Sync` and `WORKFLOW.md` `### Host task list` (`0` occurrences across all 12 phase/reference files) | `test_tool_names_stay_conditional`, `test_no_unconditional_task_creation` |
| **Bidirectional Mutation Check** | Confirms pinned-sentence tests fail when any pinned sentence is altered in memory | `test_mutation_breaks_pinned_sentences` |

---

## 5. Runbook Envelope (9-Field Specification)

| Field | Value |
|---|---|
| **Purpose** | Synchronize STRIDE v3.3.0 (`P1..P8[P8R]`) with TESM (`task_state.py`) and tri-host TUI mirrors, and validate Dual-Output phase contracts fail-closed. |
| **Preconditions** | Python 3.10+ (`pyyaml`), `jq` (for hooks), clean writable `Risk_Assessment_Report/`. Read `SKILL.md` and `WORKFLOW.md` to their ends. |
| **Initialization** | `python3 ${CLAUDE_SKILL_DIR}/scripts/phase_data.py --init --project <NAME> --path . [--detailed] --root .` followed by `task_state.py --state Risk_Assessment_Report/.phase_working/{SID}/task_queue.yaml --summary`. |
| **Primary Inputs** | Target source tree + `assets/contracts/data-model.yaml` + `knowledge/security_kb.sqlite` (`./kb` wrapper). |
| **Primary Outputs** | `data/P{N}_*.yaml` (written FIRST atomically), `reports/P{N}-*.md` (written SECOND), `_session.yaml`, `task_queue.yaml`, and published `Risk_Assessment_Report/*.md` + optional `html/`. |
| **Side Effects** | Creates/updates locked state files (`*.yaml` + `.lock`) under `Risk_Assessment_Report/.phase_working/{SESSION_ID}/`; optionally writes host UI mirror entries for current session only. |
| **Idempotency & Locking** | Every state write acquires `fcntl.flock` + `NamedTemporaryFile` + `os.replace` (`_PHASE_DATA_CACHE` invalidated on write). Queries take no write lock. Re-running `--phase-end` on unchanged valid YAML is idempotent. |
| **Failure / Recovery** | Non-zero `--phase-end` (`1`=blocking/error/blocked, `2`=warning) preserves `current_phase` cursor and `phase_end_completed: false`. Fix YAML/fields and re-run `--phase-end`. If host mirror refuses calls twice, stop mirroring cleanly and report TESM path at completion. |
| **Verification** | 5 explicit pytest suites (**58/58 passed**: metadata, formal properties, task mirror & E2E, Option B remediation, sealed holdout), `dsx` `AR-101..104` (`1.0`), bounded MC/FTA (`PASS`), plus `tmp_check/` (`59` + `35` checks). |

---

## 6. Hardening & Interface Alignment Summary (`T-03`, `T-04`, & Codex Rounds 2–5)

- **`scripts/task_state.py`**: Ported TESM engine with `S1-THINKING`..`S4-REFLECTING` + legacy phase compatibility, standalone `_print_phase_entry`, `seed_stride_session_tasks`, `_is_stride_workflow()` legacy workflow fallback, thread-reentrant + `fcntl.flock` atomic locking, `_UniqueKeyLoader`, and validate-before-domain + atomic `_session.yaml`/`_session_meta.yaml` rollback on `T-09` completion (`M02`).
- **`scripts/phase_data.py`**: Unified Dual-Output + Option-C via `_unwrap_blocks()`; `_safe_working_root()` containment check before locks/mkdir (`H02`); SHA-256 content-digest `_PHASE_DATA_CACHE` (`M04`); `_SafeUniqueLoader` checking explicit keys (and inline merge mappings) before `flatten_mapping` while rejecting `{true, 1}`/`{1, 01}` (`M04`); digest-anchored Option-C vs canonical artifact selection (`H06`); Option-C `source_sha256` change detection, commit-before-unlink `active_source: "invalidated"` tombstone preventing retired canonical resurrection (`H04`/`H06`); sequential prerequisite + cascading downstream revocation on failed/malformed replay (`H04`); inside-lock `T-09` inspection & `completed` preservation (`H13`); atomic `update_session` rollback + strict unique-entry `_session_meta.yaml` validation (`H13`/`M02`); 4-dimension `validate_p2_l1_coverage` (`H08`); per-interface/EP (`source`/`destination`, `from`/`to`, `entry_points: [IF-001]`) data-flow traceability in `p2_validate_coverage` (`H12`); 16-domain positive assessment allowlist with YAML `No` (`False`) preservation (`H09`) & `assessed: false` / `N/A` zero-credit (`M07`) in P4; `P8` resolved-file digest binding, CommonMark AST + persistent RCDATA/RAWTEXT provenance filtering, raw byte-0 frontmatter check, fail-closed `ImportError` handling, stale report, and non-deferred AP / CRITICAL+HIGH VR blocking (`H11`); and full `P8R_manifest.yaml` schema/distinct-path/count conservation validation in `finalize_p8r_session` (`M02`).
- **`scripts/stride_matrix.py` & `scripts/module_discovery.py`**: Accepted hyphenated `P-001` / `EP-API-001` IDs; fixed symlink containment via `Path.relative_to()`, `primary_type` sorting, and directory boundary prefixes.
- **`hooks/phase_end_hook.sh`, `skill_path.sh`, `kb`**: Supported Anthropic `PostToolUse` `Write` payloads without `.tool_response.success`, strict explicit-session isolation, `ERR_TMP` stderr isolation, suppressed `Next phase:` hints on blocking/error, guarded `.tool_response` type, derived `PROJECT_ROOT` & `SESSION_ID` cleanly, constructed JSON with `jq -n --arg`, enforced POSIX `#!/bin/sh` (`CDPATH`-safe single-line output `L01`), F-09 `SKILL.md` validation, and `python3` fallback.
- **`scripts/report_generator.py`**: Added HTMLParser allowlist `_SafeHTMLSanitizer` with `_VOID_DROP_TAGS` handling (`<meta>`, `<link>`, `<base>`, `<embed>`), `<meta>` CSP (`script-src 'none'` static; SHA-256 hash without `'unsafe-inline'` for Mermaid), `../` sidebar paths for `detailed/`, `</pre>` escape, and TOC anchor deduplication.
- **`scripts/unified_kb_query.py`**: Read-only SQLite URI (`?mode=ro` -> `?mode=ro&immutable=1`), fixed `_parse_json_or_csv` module calls, added lazy `SentenceTransformer` + keyword fallback + zero-norm cosine guard, `--control authentication` alias mapping, non-zero CLI error exit codes, and structured JSON errors for missing optional verification tables.

### 6.1 Multi-Round Codex (`gpt-6.2-astra`) Hardening Ledger (Rounds 1–18 Sign-Off)

| Severity Bucket | IDs Closed / Hardened | Summary of Enforcement |
|---|---|---|
| **High** | `H01`–`H14` | Void-tag HTML sanitizer (`H01`), pre-lock/pre-mkdir symlink & autodetection containment (`H02`), P2/P3 schema alignment (`H03`), cascading `phases_completed` revocation, zero-block Option-C invalidation & commit-before-unlink tombstone (`H04`), fail-closed session admission (`H05`), digest-anchored Option-C vs canonical selection (`H06`), `T-09` S1..S4 enforcement (`H07`), 4-dim P2 L1 coverage (`H08`), 16-domain explicit P4 positive allowlist + YAML `No` preservation (`H09`), zero-ID forged-ref blocking across CP1/CP2/P6 (`H10`), resolved-file SHA-256 binding, CommonMark AST + persistent RCDATA/RAWTEXT HTML provenance filtering, raw byte-0 frontmatter guard, stale report & non-deferred AP / HIGH+ VR blocking in P8 (`H11`), per-interface (`source`/`destination`, `from`/`to`, plural `entry_points`) data-flow matching (`H12`), inside-lock P8/T-09 race, atomic rollback & strict unique `_session_meta.yaml` closure (`H13`), `shlex.quote` (`H14`). |
| **Medium & Low** | `M01`–`M12`, `L01`–`L04` | Option-C relative `--root` resolution (`M01`), validate-before-domain `T-09` rollback, distinct `detailed/` VR paths & `P8R_manifest.yaml` contract (`M02`), `_session.yaml`/`_session_meta.yaml` docs sync (`M03`), YAML merge override + key/cache integrity (`M04`), P4 `domain_coverage_verification` & `assessed: false` / `N/A` zero-credit (`M07`), KB read-only & CLI error exits (`M08`–`M10`), full Round 2–18 countercheck & rollback test suite (`M12`), `CDPATH`-safe `skill_path.sh` (`L01`), synced prompt/file metrics (`L02`), legacy `pytest.ini` ignore for `tmp_check/test_phase2_knowledge_v1.1.py` (`L04`). |

---

## 7. Verification Results & References

| Suite / Check | Scope | Result |
|---|---|---|
| `pytest -p no:cacheprovider` (5 suites) | Metadata (13), Formal Properties (8), Task Mirror & Counterchecks (18), Option B Remediation (13), Sealed Holdout (6) | **58 passed, 0 failed** (after Option B & Codex/Cursor post-fix closures) |
| `cd threat-modeling && python3 -m pytest -p no:cacheprovider tmp_check/ -v` | Audit regression checks `test_audit_fixes.py` + `test_formal_properties.py` | **59 passed, 0 failed** |
| `python3 -m pytest -p no:cacheprovider tmp_check/ -v` | Root `tmp_check/test_4script_audit_fixes.py` (with `pytest.ini` `--ignore=tmp_check/test_phase2_knowledge_v1.1.py`) | **35 passed, 0 failed** |
| Syntax, DSX, MC/FTA & Dual Audits | `py_compile`, `AR-101..104` (`accuracy=1.0`), bounded MC (`3/3` mutants killed) & FTA, Codex (`gpt-6.2-astra xhigh`) & Cursor (`grok-4.7-xhigh`) | **All exit 0**; post-fix findings verified closed |

### References & Primary Sources
1. `HOST-TASK-LIST-MIRROR-GUIDE.md` (P14 v4 architecture, R1-R13, G-01/G-02, Appendices A-D).
2. `mz` reference skill (`SKILL.md` & `scripts/task_state.py` — reference TESM engine & single-writer discipline).
3. Anthropic Claude Code Tools Reference (`https://code.claude.com/docs/en/tools-reference#task-tool-availability`) — Task tools, deferred `ToolSearch`, 20k compaction behavior.
4. Agentskills.io Specification (`https://agentskills.io/specification`) — `name`, `description` <= 1024 chars, body-only rules.
5. STRIDE Internal Design Docs: [`SKILL-ARCHITECTURE-DESIGN.md`](./SKILL-ARCHITECTURE-DESIGN.md), `docs/CODEX-CLAUDE-COMPAT.md` (dev reference), `docs/COMPAT-UPGRADE-DESIGN.md` (dev reference).
6. Session Audit & Review Artifacts: `output/stride-task-mirror-arch-2026-11-29/data/{codex_astra_round1_blind.md,cross_channel_reconciliation.md,expert_panel_deliberation.md,codex_astra_round2_review.md,codex_astra_round3_signoff.md,...,codex_astra_round18_signoff.md}` (Rounds 1–18).
