<!-- Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause -->

# WORKFLOW.md - Orchestration Contracts

**Version**: 3.3.0 (20261130b)
**Purpose**: Phase orchestration, **structured data contracts**, validation gates, **FSM-enforced execution**

> **Cross-References**:
> - Global constraints and data model: See SKILL.md
> - FSM formal specification: See docs/SKILL-ARCHITECTURE-DESIGN.md §0.1-0.2

---

## §1 Workflow State Machine (FSM)

### 8-Phase FSM Definition

```
┌─────────────────────────────────────────────────────────────────┐
│                    STRIDE Threat Modeling FSM                    │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  States: {INIT, P1, P2, P3, P4, P5, P6, P7, P8, P8R, DONE, ERROR}│
│                                                                  │
│  Transitions:                                                    │
│    δ(INIT, start) → P1                                          │
│    δ(Pn, pn_complete) → P(n+1)  where n ∈ {1..7}                │
│    δ(P8, p8_complete ∧ detailed) → P8R                          │
│    δ(P8, p8_complete ∧ ¬detailed) → DONE                        │
│    δ(P8R, p8r_complete) → DONE                                  │
│    δ(Pn, validation_fail) → ERROR                               │
│    δ(ERROR, recovery_success) → Pn  (rollback)                  │
│                                                                  │
│  Accepting States: {DONE}                                        │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### State Transition Diagram

```
    INIT ──start──► P1 ──p1_complete──► P2 ──► P3 ──► P4 ──► P5 ──► P6 ──► P7 ──► P8 ──┬──► DONE
                     │                   │      │      │      │      │      │      │     │
                     └─validation_fail──►├──────┴──────┴──────┴──────┴──────┴──────┘     │
                                         ▼                                                │
                                       ERROR ──recovery_success──► (rollback)             │
                                                                                          │
                                         (if --detailed or user confirms)                 │
                                         P8 ──p8_complete∧detailed──► P8R ──p8r_complete──┘
```

### Phase Internal 4-Gate Sub-FSM (Synchronized with TESM `S1..S4`)

Each Phase `Pn` (`T-0N` in `task_queue.yaml`) internally executes the locked TESM step FSM via `scripts/task_state.py`:

```
ENTRY ─[check_pass]─► S1-THINKING ─► S2-PLANNING ─► S3-EXECUTING ◄─loop─► S4-REFLECTING ─► EXIT (--complete)
  │                                                                                               │
  └─[check_fail]──────────────────────────────────────────────────────────────────────────────────┘
                                                                                    (emit pn_complete)
```

> **Entry Gate Details**: See each `${CLAUDE_SKILL_DIR}/phases/P{N}-*.md` file and `SKILL.md` "Task Surface Sync".

---

## §1.1 Data Flow Architecture

> **Principle**: YAML is data (machine-readable), Markdown is report (human-readable). Separate concerns!
> **Directory structure definition**: See SKILL.md §2.2

```
DATA FLOW CHAIN (strict, no gaps):
  P1 → writes P1_project_context.yaml → P2 reads it
  P2 → writes P2_dfd_elements.yaml → P3 reads it
  ...
  P7 → writes P7_mitigation_plan.yaml → P8 reads it
  P8R (optional) → reads P6+P7+P8 YAML → writes P8R_manifest.yaml + VR-xxx.md files

❌ FORBIDDEN: P{N+1} reading P{N}'s .md report for data extraction
✅ REQUIRED: P{N+1} reading P{N}'s .yaml data file directly
```

---

## §1.2 Session Initialization

### Session ID Generation

> **Format Definition**: See SKILL.md §2.4

```
SESSION_ID = {PROJECT_NAME}_{YYYYMMDD_HHMMSS}
Example: OPEN-WEBUI_20260130_143022
```

### Directory Creation (Automated via `--init`)

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/phase_data.py" --init --project "${PROJECT_NAME}" --path . [--detailed] --root .
# Creates Risk_Assessment_Report/.phase_working/${SESSION_ID}/{data,reports}/
# plus _session.yaml, _session_meta.yaml, and task_queue.yaml (T-01..T-08, or T-09 with --detailed)
```

### Session Metadata Schema

```yaml
# Global Index: Risk_Assessment_Report/.phase_working/_session_meta.yaml
# Session Record: Risk_Assessment_Report/.phase_working/{SESSION_ID}/_session.yaml
# TESM Queue:    Risk_Assessment_Report/.phase_working/{SESSION_ID}/task_queue.yaml
schema_version: "3.3.0"
session_id: "{PROJECT}_{YYYYMMDD_HHMMSS}"
project_name: "PROJECT-NAME"
project_path: "/absolute/path"
started_at: "ISO8601"
skill_version: "3.3.0"
current_phase: 1                  # Active STRIDE phase number (1..8)
phases_completed: []              # Completed phase numbers in order
status: "in_progress"             # in_progress | p8_completed_p8r_pending | completed | aborted

extraction_status:
  phase{N}:
    extracted: false
    entities: 0
    blocks: []
    phase_end_completed: false
# (Global index _session_meta.yaml also tracks current_session & last_completed)
```

### Sessions Index (Optional)

```yaml
# Risk_Assessment_Report/.phase_working/_sessions_index.yaml
sessions:
  - session_id: "OPEN-WEBUI_20260130_143022"
    project_name: "OPEN-WEBUI"
    started_at: "2026-01-30T14:30:22Z"
    status: "completed"
    current_phase: 8
  - session_id: "OPEN-WEBUI_20260129_100000"
    project_name: "OPEN-WEBUI"
    started_at: "2026-01-29T10:00:00Z"
    status: "completed"
    current_phase: 8
```

### Host task list

The host's task list is a view of `task_queue.yaml`, kept by the Lead where the host offers one (`SKILL.md` "Task Surface Sync"). Nothing in the workflow depends on it. The tool's own limits govern the view: its statuses, how many steps may be in progress, the size of its list. They never change TESM or `_session.yaml`. Keep one entry per phase task (`T-01..T-08`, or `T-01..T-09` with `--detailed`) rather than sub-task proliferation (single-tier queue invariant).

**Deciding.** Look at the tool definitions in the current context; never call a tool to see whether it exists. Use the first complete interface below; a session normally offers only one:
- the **Task tools**: `TaskCreate`, `TaskUpdate` and `TaskList` together (`TaskGet` when it is there too). A tool the host lists by name as deferred, with its schema not yet loaded, counts as offered: load its schema with the host's tool-search call (Claude Code: `ToolSearch` with `select:TaskCreate,TaskUpdate,TaskList`) before its first call, and never call it unloaded. Loading a schema is not a probe.
- a **replacement list**, where each call replaces the whole list: `TodoWrite` (Claude Code, offered instead of the Task tools when `CLAUDE_CODE_ENABLE_TASKS=0`), `update_plan` (Codex) or `update_steps` (Antigravity CLI, `agy`).
Background-task tools are not task lists: `agy`'s `manage_task` and Claude Code's `TaskStop` list, stop or feed background processes. With no interface, after a "no such tool", "disabled" or permission answer, or when the caller forbids session writes or non-read tools, there is no mirror in this context; look again only after a resume or compaction.

**Saved first.** Mirror a transition only after its `task_state.py` command exited 0: the script prints the transition before it saves, so the printed line alone is not the proof. A `--set-phase` that exits 3 and prints "phase saved" did save the phase. When unsure, read `-g` and mirror what it shows. After a resume or a compaction, read `task_queue.yaml` itself for the full descriptions and block reasons: `-g` cuts descriptions at 40 characters and shows no reasons. For mirroring, "the ACTIVE task" refers to each task whose transition was saved.

**What and when.** Mirror every saved change: `--register` from S-Init c on (a task registered later is mirrored once it is saved), `--start`, `--set-phase`, `--pause`, `--block`, `--unblock`, `--skip` and `--complete`. Never send a mirror call before Intake / `--init` or before S-Init c. Put the mirror call first in the next message, beside that message's first tool call, so the view changes while the work runs and no turn is added. When no work call follows (final report, a checkpoint pause, a session that stops blocked), send the call on its own and write the reply after its result. If the host refuses the call's arguments, correct them once without running `task_state.py` again; a second refusal ends the mirror.

**Identity and presentation.** An entry's identity text is fixed once it is sent. The Task tools' subject, `TodoWrite`'s `content` and `update_plan`'s `step` are `T-NN [<session-id>] <description>`. An `update_steps` `title` is 2–6 plain words with no `T-NN`, session tag, phase code or code identifier. The phase and a block reason are presentation, and they follow the task's current saved state, not the command that changed it:
- the phase goes in the `activeForm` (Task tools, `TodoWrite`), for example `S3 executing: Analyzing P2 data flows`, or in `update_plan`'s `explanation`;
- a block reason goes in the description (Task tools) or in `update_plan`'s `explanation`;
- where the interface has no such field (`update_steps`, and a blocked `TodoWrite` entry, whose `activeForm` is not shown), say it in one sentence in the message that carries the call.
Phase words: S1 `thinking`, S2 `planning`, S3 `executing`, S4 `reflecting`. Show a phase only while the task is ACTIVE with a saved phase, and a reason only while it is BLOCKED.

**Status map.**

| TESM | Task tools | `TodoWrite`, `update_plan` | `update_steps` |
|---|---|---|---|
| PENDING | `pending` | `pending` | `pending` |
| ACTIVE | `in_progress` | `in_progress` | `in_progress` |
| DONE | `completed` | `completed` | `done` |
| BLOCKED | `pending`, with "BLOCKED: <reason>" in the description; remove the line on `--unblock` or `--skip` | `pending` | `pending` |
| SKIPPED | `TaskUpdate(status="deleted")` on this session's entry; never create or recreate it | left out | `skipped`, kept in the list |

BLOCKED is not final, so no host shows it as finished. When the tool's description allows only one step in progress (Codex's `update_plan` says so), mark the ACTIVE task that the next call works on; show any other ACTIVE task as `pending` and name it in the presentation.

**Task tools.**
- *Identity.* `TaskCreate` with the subject `T-NN [<session-id>] <description>`, a description whose first line is `TESM: <absolute path of task_queue.yaml>`, an `activeForm` and `metadata={"tesm_id": "T-NN", "session": "<session-id>"}`. The metadata is a supplement: `TaskList` and `TaskGet` do not return it.
- *Ownership.* An entry is this session's when this context created it (the id came back from your `TaskCreate`), or when its subject starts with `T-NN [<session-id>]` and `TaskGet` shows this session's `TESM:` path. A session id alone is not proof: two copies can collide. Change or delete only such an entry; when you cannot show it, leave the entry as it is and create your own. Never touch another session's entries.
- *Reconcile.* Start with one `TaskList` call on its own, with no other mirror call in the same message, and wait for its answer; then create this session's missing tasks except SKIPPED ones, and correct each status. Reconcile at three points:
  1. after S-Init c (the seeded `T-01..T-08`/`T-09` queue and dependency DAG exist);
  2. after a resume or a compaction, once the state files are read;
  3. before the final report, after the final transitions, also when the session stops blocked.

**Replacement list** (`TodoWrite`, `update_plan`, `update_steps`). There is no `TaskList` here and no per-entry update: each call sends the whole list. Send this session's tasks in `-g` order, in the fields that tool takes (`TodoWrite`: `content`, `status`, `activeForm`; `update_plan`: `plan` items of `step` and `status`, and an `explanation`; `update_steps`: `steps` of `title` and `status`), at the moments above and at the three reconcile points. The list is this session's to replace when this session or this request started it. While it holds an unfinished checklist from work outside this session, keep no mirror: the call would erase that checklist. After a resume or a compaction, send the list again from `task_queue.yaml`.
- *`update_steps`.* Mirror only while the queue holds 3 to 12 tasks, SKIPPED ones included; check this at every mirror point, start when the queue enters that range and stop when it leaves it. Send one step per task in `-g` order; never group tasks or pad the list. At S-Init c every step is `pending`; the first `in_progress` comes with the first saved `--start`. Reuse each title you still have; after a compaction, write it again from the description. Also send the list with the first tool call after each user message, until a live check shows that the checklist survives user turns.

**When there was no usable interface, or it stopped working**, say one of these in the final summary, with the actual reason:
- "The host task list was not kept: <reason, e.g. this run had no task-list tool, or `update_steps` takes 3 to 12 steps and this session has N tasks>. Task state: `<path>`, <counts by state>."
- "The host task list stopped being kept when <reason, e.g. its tool became unavailable, or Codex rejected `update_plan` in Plan mode>; entries made before may be stale. Task state: `<path>`."

**Host facts.** Whether to enable the tools is the user's choice; `threat-modeling` changes no settings.
- *Claude Code*: Task tools may be delivered as deferred tools whose schemas are loaded via `ToolSearch`; `TodoWrite` replaces them when `CLAUDE_CODE_ENABLE_TASKS=0`.
- *Codex* (CLI 0.171.0): `update_plan` allows at most one `in_progress` step and rejects `update_plan` in Plan mode (switch to execute/default mode or end the mirror on refusal).
- *Antigravity CLI* (`agy` 1.5.18): `update_steps` replaces a list of 3 to 12 steps and hides once all steps are finished; `agy` caps single file reads at 46,080 bytes.

---

## §2 Phase Execution Protocol

> **FSM Enforcement**: Phase transitions are governed by the FSM defined in §1.
> **Entry Gate Details**: See `@phases/P{N}-*.md` for per-phase 4-Gate protocol.
> **Global Constraints**: See SKILL.md §10-11 for execution invariants.

### Phase Execution Algorithm

```
FOR each phase N in [1..8] (and P8R if --detailed):
  1. PRECONDITION: current_state == P{N-1}.completed (except P1)
  2. TESM start: python3 "${CLAUDE_SKILL_DIR}/scripts/task_state.py" --state Risk_Assessment_Report/.phase_working/${SESSION_ID}/task_queue.yaml --start --id T-0N
     (mirror ACTIVE status if host task list is offered per "Host task list" above)
  3. Read ${CLAUDE_SKILL_DIR}/phases/P{N}-*.md (read to end)
  4. Execute 4-Gate: S1-THINKING → S2-PLANNING → S3-EXECUTING → S4-REFLECTING (--set-phase)
  5. Write: Risk_Assessment_Report/.phase_working/${SESSION_ID}/data/P{N}_*.yaml (PRIMARY)
  6. Write: Risk_Assessment_Report/.phase_working/${SESSION_ID}/reports/P{N}-*.md (SECONDARY)
  7. Validate: python3 "${CLAUDE_SKILL_DIR}/scripts/phase_data.py" --phase-end --phase N --session-id "${SESSION_ID}" --root .
  8. IF exit_code == 0: δ(P{N}, p{n}_complete) → P{N+1}; run task_state.py --complete --id T-0N
  9. IF exit_code != 0: keep phase cursor fixed, δ(P{N}, validation_fail) → fix YAML and retry --phase-end

POST-P8 (Optional P8R):
  IF --detailed flag OR user confirms after P8:
    1. Run `phase_data.py --p8r-open --session-id "${SESSION_ID}" --root .` (or if T-09 is absent in task_queue.yaml, `--register --id T-09` + `--start --id T-09`); read `${CLAUDE_SKILL_DIR}/phases/P8R-DETAILED-REPORT.md`
    2. If replaying an earlier phase with modified YAML payload, run `task_state.py --reopen --phase N` (or `--id T-0N`) alongside `phase_data.py --phase-end` so downstream tasks reopen atomically
    3. Read P6+P7+P8 YAML data and execute S1..S4 steps (`--set-phase S1..S4`)
    4. Generate per-VR detailed analysis reports in Risk_Assessment_Report/detailed/VR-{NNN}-{slug}.md
    5. Write: Risk_Assessment_Report/.phase_working/${SESSION_ID}/data/P8R_manifest.yaml
    6. Mark T-09 complete via `task_state.py --complete --id T-09`
```

### Checkpoint Phases (User Confirmation Required)

| Phase | Checkpoint | Purpose |
|-------|------------|---------|
| P5 | After threat enumeration | User confirms threat list completeness |
| P6 | After risk validation | User confirms attack paths before mitigation |
| P7 | After mitigation planning | User confirms remediation plan before report |

### §2.1 Multi-Perspective Parallel Analysis

Each phase (P2-P8) supports host-neutral parallel sub-agent delegation (`Agent`/`Task` on Claude Code, sub-agents on Codex, or `invoke_subagent` on Antigravity CLI). Multiple independent read-only/isolated perspectives analyze the same upstream data and return structured findings to the Lead (Single Writer), which writes `task_queue.yaml`, `_session.yaml`, and phase YAML files.

> **Rationale**: A single reviewer gravitates toward one issue type. Independent perspectives provide complementary coverage.
> **Detailed Prompts**: See each `@phases/P{N}-*.md` Step 4

| Phase | Perspectives | Roles |
|-------|-------------|-------|
| P1 | — | Lead only (project understanding, no security analysis) |
| P2 | 2 | Architect, Security Expert |
| P3 | 2 | Architect, Security Expert |
| P4 | 7 | Infrastructure Expert, AppSec Expert, Data Expert, Advanced Threat Expert, Architect, Code Auditor, Penetration Tester |
| P5 | 4 | Architecture Perspective, Code Implementation Perspective, Security Testing Perspective, Penetration Testing Perspective |
| P6 | 4 | Architect, Attack Path Analyst, Vulnerability Researcher, Penetration Test Planner |
| P7 | 5 | Architect, Code Auditor, Security Researcher, Penetration Tester, Tester |
| P8 | 4 groups | 8 reports → 4 parallel groups × 2 reports each |

**Merge Protocol**: Union of findings → deduplicate by entity ID → keep highest severity on conflict → union of unique CWE/CAPEC/ATT&CK mappings.

---

## §3 Phase Data Contracts (YAML Files)

> **Complete Schema Definitions**: See `@assets/contracts/data-model.yaml`

### Contract Summary Table

| Phase | File | Key Fields | Validation |
|-------|------|------------|------------|
| P1 | `P1_project_context.yaml` | module_inventory, entry_point_inventory, discovery_checklist | checklist.coverage == 100% |
| P2 | `P2_dfd_elements.yaml` | interface_inventory, data_flow_traces, dfd_elements | l1_coverage == 100% |
| P3 | `P3_boundary_context.yaml` | boundaries[], interfaces[], cross_boundary_flows[] | boundaries non-empty |
| P4 | `P4_security_gaps.yaml` | gaps[], design_matrix (16 domains) | 16 domains assessed |
| P5 | `P5_threat_inventory.yaml` | threats[], summary (by_stride, by_element, by_risk) | total > 0 |
| P6 | `P6_validated_risks.yaml` | risk_details[], poc_details[], attack_paths[] | count conservation |
| P7 | `P7_mitigation_plan.yaml` | mitigations[], roadmap (P0-P3) | every VR has MIT |
| P8 | `P8_report_manifest.yaml` | generated_reports[], statistics | all reports generated |
| P8R | `P8R_manifest.yaml` | reports[], cross_reference_integrity | count conservation (optional) |

### Common Header (All Phases)

```yaml
schema_version: "3.3.0"
phase: {N}
generated_at: "ISO8601"
input_ref: "P{N-1}_*.yaml"  # Traceability (except P1)
```

### P5 Threat ID Format

```yaml
# Threat ID: T-{STRIDE}-{ElementID}-{Seq}
# Example: T-S-P-001-001 (Spoofing threat for Process P-001)
threats:
  - id: T-S-P-001-001
    stride_category: "S"
    element_id: "P-001"
    cwe_refs: ["CWE-287"]
    capec_refs: ["CAPEC-151"]
```

### P6 Count Conservation (CRITICAL)

```yaml
risk_summary:
  total_identified: 45      # From P5
  total_verified: 15        # Exploitable
  total_theoretical: 20     # Possible
  total_pending: 5          # Under investigation
  total_excluded: 5         # False positives
  # INVARIANT: 15 + 20 + 5 + 5 = 45

risk_details:
  - id: VR-001
    threat_refs: ["T-S-P-001-001"]  # Links back to P5
    validation_status: "verified|theoretical|pending|excluded"
```

### P7 Mitigation Priority

```yaml
mitigation_plan:
  mitigations:
    - id: MIT-001
      risk_refs: ["VR-001"]  # Links back to P6
      priority: "P0|P1|P2|P3"
  roadmap:
    immediate: ["MIT-001"]   # P0: Fix now
    short_term: ["MIT-003"]  # P1: 7 days
    medium_term: ["MIT-004"] # P2: 30 days
    long_term: ["MIT-006"]   # P3: Backlog
```

---

## §4 Validation Gates

### Exit Codes

| Code | Meaning | Action |
|------|---------|--------|
| 0 | Pass | Proceed to next phase |
| 1 | Missing data | Fix YAML and revalidate |
| 2 | Schema validation failed | Fix structure and revalidate |

### Phase-Specific Validation

| Phase | Data File Required | Validation Criteria |
|-------|-------------------|---------------------|
| 1 | P1_project_context.yaml | module_inventory + entry_point_inventory + discovery_checklist |
| 2 | P2_dfd_elements.yaml | l1_coverage.coverage_percentage == 100 |
| 3 | P3_boundary_context.yaml | boundaries[] non-empty |
| 4 | P4_security_gaps.yaml | design_matrix with 16 domains |
| 5 | P5_threat_inventory.yaml | threat_inventory.summary.total > 0 |
| 6 | P6_validated_risks.yaml | Count conservation balanced |
| 7 | P7_mitigation_plan.yaml | Every VR-xxx has MIT-xxx |
| 8 | P8_report_manifest.yaml | 4 mandatory reports generated (8 with `--debug`) |

### Count Conservation

```
P5.threat_inventory.summary.total ==
  P6.risk_summary.total_verified +
  P6.risk_summary.total_theoretical +
  P6.risk_summary.total_pending +
  P6.risk_summary.total_excluded
```

---

## §5 STRIDE per Element Matrix

| Element Type | S | T | R | I | D | E |
|--------------|---|---|---|---|---|---|
| Process      | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Data Store   |   | ✓ | ✓ | ✓ | ✓ |   |
| Data Flow    |   | ✓ |   | ✓ | ✓ |   |
| External (source) | ✓ |   | ✓ |   |   |   |

---

## §6 Error Recovery

### Validation Failure

1. Read error message from validation output
2. Identify missing/invalid fields in YAML
3. Fix YAML data file
4. Re-run validation
5. Only then update report

### Session Interruption

1. Check `Risk_Assessment_Report/.phase_working/{SESSION_ID}/task_queue.yaml` and `_session.yaml` / `_session_meta.yaml`
2. Re-read `SKILL.md` and `WORKFLOW.md` if compacted; reconcile host task mirror if enabled
3. Load the last completed phase YAML data file from `data/` subdirectory and resume from the active phase/step (`S1..S4`)

> **SESSION_ID Format**: `{PROJECT_NAME}_{YYYYMMDD_HHMMSS}`
> Example: `OPEN-WEBUI_20260130_143022`

---

## §7 Final Report Output

> **Directory Structure**: See SKILL.md §2.2 for complete structure
> **Naming Convention**: See SKILL.md §2.3

### Report Summary

| Category | Files | Source |
|----------|-------|--------|
| Required (4) | RISK-ASSESSMENT-REPORT, RISK-INVENTORY, MITIGATION-MEASURES, PENETRATION-TEST-PLAN | P6-P8 YAML |
| Extended (4) | ARCHITECTURE-ANALYSIS, DFD-DIAGRAM, COMPLIANCE-REPORT, ATTACK-PATH-VALIDATION | P1-P7 YAML |
| Phase (7) | P1-P7-*.md | Phase execution |
| Detailed (P8R) | detailed/VR-{NNN}-{slug}.md per validated risk | P6+P7 YAML (optional) |
| HTML | html/*.html + html/index.html | report_generator.py (optional) |

### Multi-Session Support

```
Risk_Assessment_Report/.phase_working/
├── _sessions_index.yaml                   ← Optional session index
├── {PROJECT}_{YYYYMMDD_HHMMSS}/          ← Historical sessions
└── {PROJECT}_{YYYYMMDD_HHMMSS}/          ← Current session (active, with _session.yaml + task_queue.yaml)
```

> **Session isolation enables**: Incremental analysis, historical comparison, rollback capability

---

**End of WORKFLOW.md** (~397 lines, ~4.8K tokens)
