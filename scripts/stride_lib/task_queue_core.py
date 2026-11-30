# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Core Task Execution State Machine (TESM) queue rules, DAG validation, and reopen/P8R transitions."""

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

VALID_STATUSES = {"pending", "active", "done", "blocked", "skipped"}
TERMINAL_STATUSES = {"done", "skipped"}
SATISFIES_DEPENDENCY = {"done"}

PHASES = ["S1-THINKING", "S2-PLANNING", "S3-EXECUTING", "S4-REFLECTING"]
LEGACY_PHASES = {
    "P1": "S1-THINKING",
    "P1-THINKING": "S1-THINKING",
    "P1-DECOMPOSE": "S1-THINKING",
    "G1": "S1-THINKING",
    "G1-THINKING": "S1-THINKING",
    "P2": "S2-PLANNING",
    "P2-PLANNING": "S2-PLANNING",
    "P2-ANALYZE": "S2-PLANNING",
    "G2": "S2-PLANNING",
    "G2-PLANNING": "S2-PLANNING",
    "P3": "S3-EXECUTING",
    "P3-EXECUTION": "S3-EXECUTING",
    "P3-ENGINEER": "S3-EXECUTING",
    "G3": "S3-EXECUTING",
    "G3-EXECUTING": "S3-EXECUTING",
    "P4": "S4-REFLECTING",
    "P4-DISCOVER": "S4-REFLECTING",
    "P5": "S4-REFLECTING",
    "P5-SYNTHESIZE": "S4-REFLECTING",
    "G4": "S4-REFLECTING",
    "G4-REFLECTING": "S4-REFLECTING",
}

STRIDE_STANDARD_TASKS = [
    ("T-01", 1, [], "Understand the project", "P1_project_context.yaml + P1 report pass --phase-end"),
    ("T-02", 2, ["T-01"], "Map data flows", "P2_dfd_elements.yaml (100% L1 coverage) + P2 report pass --phase-end"),
    ("T-03", 3, ["T-02"], "Identify trust boundaries", "P3_boundary_context.yaml + P3 report pass --phase-end"),
    ("T-04", 4, ["T-03"], "Review security controls", "P4_security_gaps.yaml (16 domains) + P4 report pass --phase-end"),
    ("T-05", 5, ["T-04"], "Enumerate threats", "P5_threat_inventory.yaml + P5 report pass --phase-end"),
    ("T-06", 6, ["T-05"], "Validate risks", "P6_validated_risks.yaml (CP1 balanced) + P6 report pass --phase-end"),
    ("T-07", 7, ["T-06"], "Plan mitigations", "P7_mitigation_plan.yaml (every VR covered) + P7 report pass --phase-end"),
    ("T-08", 8, ["T-07"], "Generate reports", "P8_report_manifest.yaml + all deliverable reports pass --phase-end"),
]

STRIDE_DETAILED_TASK = (
    "T-09", 9, ["T-08"], "Expand risk reports", "P8R_manifest.yaml + detailed/VR-*.md generated per VR",
)


class Transition(NamedTuple):
    target: str
    check_dependencies: bool = False
    require_reason: bool = False


class Violation(NamedTuple):
    """A check kind and its subject, with a diagnostic for readers."""

    key: tuple
    message: str


TRANSITIONS = {
    ("pending", "--start"): Transition("active", check_dependencies=True),
    ("pending", "--skip"): Transition("skipped", require_reason=True),
    ("active", "--complete"): Transition("done"),
    ("active", "--block"): Transition("blocked"),
    ("active", "--pause"): Transition("pending"),
    ("active", "--skip"): Transition("skipped", require_reason=True),
    ("active", "--reopen"): Transition("pending"),
    ("blocked", "--unblock"): Transition("active"),
    ("blocked", "--skip"): Transition("skipped", require_reason=True),
    ("blocked", "--reopen"): Transition("pending"),
    ("done", "--reopen"): Transition("pending"),
    ("skipped", "--reopen"): Transition("pending"),
}

_STRIDE_ALLOWED_STEP_TRANSITIONS = {
    None: {"S1-THINKING"},
    "S1-THINKING": {"S1-THINKING", "S2-PLANNING"},
    "S2-PLANNING": {"S2-PLANNING", "S3-EXECUTING"},
    "S3-EXECUTING": {"S3-EXECUTING", "S4-REFLECTING"},
    "S4-REFLECTING": {"S3-EXECUTING", "S4-REFLECTING"},
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _facade_save_state(path: Path, state: dict, fallback_fn=None) -> None:
    """Invoke save_state through the active task_state module so monkeypatches and __main__ apply."""
    mod = sys.modules.get("task_state")
    if mod is None:
        main_mod = sys.modules.get("__main__")
        if main_mod is not None and str(getattr(main_mod, "__file__", "")).endswith("task_state.py"):
            mod = main_mod
    if mod is not None and hasattr(mod, "save_state"):
        fn = mod.save_state
    elif fallback_fn is not None:
        fn = fallback_fn
    else:
        scripts_dir = str(Path(__file__).resolve().parent.parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import task_state
        fn = task_state.save_state
    fn(path, state)


def _history_transition_is_allowed(current: str, target: str, entry: dict) -> bool:
    return any(
        source == current
        and transition.target == target
        and ("command" not in entry or entry["command"] == command)
        for (source, command), transition in TRANSITIONS.items()
    )


def _is_stride_workflow(state: dict) -> bool:
    if state.get("workflow") == "stride":
        return True
    tasks = state.get("tasks") or {}
    return isinstance(tasks, dict) and all(f"T-0{i}" in tasks for i in range(1, 9))


def _canonical_phase(phase):
    return LEGACY_PHASES.get(phase, phase) if isinstance(phase, str) else phase


def _dependency_reaches(dependencies: dict, start: str, target: str) -> bool:
    pending = [start]
    seen = {start}
    while pending:
        task = pending.pop()
        if task == target:
            return True
        unseen = dependencies[task] - seen
        seen.update(unseen)
        pending.extend(unseen)
    return False


def _active_interval_phase(history: list[dict]):
    for entry in reversed(history):
        status = entry.get("status")
        if isinstance(status, str) and status in VALID_STATUSES:
            break
        if status == "phase" and entry.get("command", "--set-phase") == "--set-phase":
            return entry.get("phase")
    return None


def state_violations(state: dict) -> list[Violation]:
    """Check lifecycle/phase history and dependency references, without inferring past readiness."""
    violations = []
    for key in ("session", "goal", "created"):
        if state.get(key) is not None and not isinstance(state[key], str):
            violations.append(Violation(("state_field_type", key), f"state: {key} must be a string or null"))
    tasks = state["tasks"]
    for tid, task in tasks.items():
        prefix = f"task {tid}: "
        if not isinstance(tid, str):
            violations.append(Violation(("id_type", tid), prefix + "id must be a string"))
        if "priority" in task and type(task["priority"]) is not int:
            violations.append(Violation(("priority_type", tid), prefix + "priority must be an integer"))
        phase = task.get("phase")
        canonical_phase = _canonical_phase(phase)
        if phase is not None and (not isinstance(phase, str) or canonical_phase not in PHASES):
            violations.append(Violation(("invalid_phase", tid), prefix + f"phase {phase!r} is not in PHASES"))
        interval_phase = stored_history_phase = None
        for key in ("description", "acceptance", "reason", "started_at", "completed_at"):
            if task.get(key) is not None and not isinstance(task[key], str):
                violations.append(Violation(("task_field_type", tid, key), prefix + f"{key} must be a string or null"))
        status = task.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            violations.append(Violation(("invalid_status", tid), prefix + f"status {status!r} is not in VALID_STATUSES"))
        history = task.get("history")
        if not isinstance(history, list) or not history or any(not isinstance(e, dict) for e in history):
            violations.append(Violation(("history_shape", tid), prefix + "history must be a non-empty list of mappings"))
        else:
            lifecycle = None
            for i, entry in enumerate(history):
                entry_status = entry.get("status")
                if entry_status == "phase":
                    if entry.get("command", "--set-phase") != "--set-phase":
                        violations.append(Violation(
                            ("phase_command", tid, i),
                            prefix + f"history[{i}] phase entry requires --set-phase",
                        ))
                    entry_phase = entry.get("phase")
                    canonical_entry_phase = _canonical_phase(entry_phase)
                    if not isinstance(canonical_entry_phase, str) or canonical_entry_phase not in PHASES:
                        violations.append(Violation(
                            ("invalid_history_phase", tid, i),
                            prefix + f"history[{i}] phase {entry_phase!r} is not in PHASES",
                        ))
                    elif _is_stride_workflow(state):
                        prev_canon = _canonical_phase(stored_history_phase)
                        if canonical_entry_phase not in _STRIDE_ALLOWED_STEP_TRANSITIONS.get(prev_canon, set()):
                            violations.append(Violation(
                                ("invalid_stride_step_order", tid, i),
                                prefix + f"history[{i}] invalid STRIDE step transition {prev_canon!r} -> {canonical_entry_phase!r}",
                            ))
                    if entry.get("command", "--set-phase") == "--set-phase":
                        interval_phase = stored_history_phase = entry_phase
                    if lifecycle != "active":
                        violations.append(Violation(
                            ("phase_inactive", tid, i),
                            prefix + f"history[{i}] phase entry requires an active lifecycle status",
                        ))
                elif isinstance(entry_status, str) and entry_status in VALID_STATUSES:
                    if lifecycle is None:
                        if entry_status != "pending":
                            violations.append(Violation(
                                ("initial_status", tid),
                                prefix + "first lifecycle status must be pending",
                            ))
                        if entry.get("command", "--register") != "--register":
                            violations.append(Violation(
                                ("initial_command", tid, i),
                                prefix + f"history[{i}] first lifecycle entry requires --register",
                            ))
                    else:
                        if not _history_transition_is_allowed(lifecycle, entry_status, entry):
                            command = f" via {entry['command']}" if "command" in entry else ""
                            violations.append(Violation(
                                ("invalid_transition", tid, i),
                                prefix + f"history[{i}] transition {lifecycle} -> {entry_status}{command} is not allowed",
                            ))
                        current_writer = "command" in entry or "sequence" in entry
                        if current_writer:
                            if lifecycle == "active" and _canonical_phase(entry.get("phase")) != _canonical_phase(interval_phase):
                                violations.append(Violation(
                                    ("exit_phase_mismatch", tid, i),
                                    prefix + f"history[{i}] exit phase {entry.get('phase')!r} does not equal last history phase {interval_phase!r}",
                                ))
                            if lifecycle == "active" and entry_status == "done" and _is_stride_workflow(state):
                                if _canonical_phase(interval_phase) != "S4-REFLECTING" and not entry.get("forced"):
                                    violations.append(Violation(
                                        ("stride_incomplete_steps", tid, i),
                                        prefix + f"history[{i}] STRIDE task completed at {interval_phase!r} without reaching S4-REFLECTING",
                                    ))
                            stored_history_phase = None
                        if current_writer or entry_status == "active":
                            interval_phase = None
                    lifecycle = entry_status
                else:
                    violations.append(Violation(
                        ("invalid_history_status", tid, i),
                        prefix + f"history[{i}] status {entry_status!r} must be a lifecycle status or phase",
                    ))
            if lifecycle is None:
                violations.append(Violation(("missing_lifecycle", tid), prefix + "history must contain a lifecycle entry"))
            elif lifecycle != status:
                violations.append(Violation(
                    ("lifecycle_mismatch", tid),
                    prefix + f"last lifecycle status {lifecycle!r} does not equal status {status!r}",
                ))
        if canonical_phase != _canonical_phase(stored_history_phase) and (status == "active" or phase is not None):
            violations.append(Violation(
                ("stored_phase_mismatch", tid),
                prefix + f"stored phase {phase!r} does not equal last history phase {stored_history_phase!r}",
            ))
        for i, dep in enumerate(task.get("depends_on", [])):
            if dep == tid:
                violations.append(Violation(("self_dependency", tid, i), prefix + "depends_on must not include the task itself"))
            elif not isinstance(dep, str) or dep not in tasks:
                violations.append(Violation(("invalid_dependency", tid, i), prefix + f"depends_on {dep!r} must name an existing task"))
    dependencies = {
        tid: {dep for dep in task.get("depends_on", []) if isinstance(dep, str) and dep in tasks and dep != tid}
        for tid, task in tasks.items()
    }
    dependents = {tid: [] for tid in tasks}
    for tid, deps in dependencies.items():
        for dep in deps:
            dependents[dep].append(tid)
    ready = [tid for tid, deps in dependencies.items() if not deps]
    while ready:
        tid = ready.pop()
        for dependent in dependents[tid]:
            dependencies[dependent].discard(tid)
            if not dependencies[dependent]:
                ready.append(dependent)
    for tid, deps in dependencies.items():
        for dep in sorted(deps):
            if _dependency_reaches(dependencies, dep, tid):
                violations.append(Violation(
                    ("dependency_cycle", tid, dep),
                    f"task dependencies: dependency cycle detected on {tid} -> {dep}",
                ))
    return violations


def verify_state(state: dict) -> list[str]:
    """Return display messages for callers of the verifier."""
    return [violation.message for violation in state_violations(state)]


def reopen_queue_tasks(
    state: dict,
    from_phase: int,
    *,
    include_p8r: bool = True,
    command: str = "--reopen",
) -> list[str]:
    """Idempotently reopen tasks corresponding to phases >= from_phase without erasing history."""
    if not isinstance(from_phase, int) or from_phase < 1 or from_phase > 8:
        raise ValueError(f"from_phase must be 1..8, got {from_phase!r}")
    tasks = state.get("tasks") or {}
    reopened: list[str] = []
    target_ids = [f"T-0{p}" for p in range(from_phase, 9)]
    if include_p8r and "T-09" in tasks:
        target_ids.append("T-09")
    ts = now_iso()
    for tid in target_ids:
        task = tasks.get(tid)
        if not isinstance(task, dict):
            continue
        cur = str(task.get("status", "pending"))
        if cur == "pending":
            if task.get("phase") is not None:
                task["phase"] = None
            continue
        entry: dict = {"status": "pending", "command": command, "timestamp": ts}
        if cur == "active":
            entry["phase"] = _active_interval_phase(task.get("history") or [])
        task["status"] = "pending"
        task["phase"] = None
        task["completed_at"] = None
        task.setdefault("history", []).append(entry)
        reopened.append(tid)
    return reopened


def p8r_open_queue_task(state: dict) -> str:
    """Idempotently ensure T-09 exists and is active (unless already done) in task_queue."""
    tasks = state.setdefault("tasks", {})
    ts = now_iso()
    if "T-09" not in tasks:
        tid, priority, deps, desc, acceptance = STRIDE_DETAILED_TASK
        tasks[tid] = {
            "description": desc,
            "status": "pending",
            "phase": None,
            "depends_on": list(deps),
            "acceptance": acceptance,
            "priority": priority,
            "retries": 0,
            "max_retries": 3,
            "started_at": None,
            "completed_at": None,
            "artifacts": [],
            "reason": None,
            "history": [{"status": "pending", "command": "--register", "timestamp": ts}],
        }
    t09 = tasks["T-09"]
    cur = str(t09.get("status", "pending"))
    if cur == "done" or cur == "active":
        return f"unchanged:{cur}"
    if cur in ("blocked", "skipped"):
        t09["status"] = "pending"
        t09["phase"] = None
        t09.setdefault("history", []).append({"status": "pending", "command": "--reopen", "timestamp": ts})
    t08 = tasks.get("T-08") or {}
    if t08.get("status") != "done":
        raise ValueError("Cannot open T-09 via --p8r-open before T-08 is done")
    t09["status"] = "active"
    t09["phase"] = None
    if t09.get("started_at") is None:
        t09["started_at"] = ts
    t09.setdefault("history", []).append({"status": "active", "command": "--start", "timestamp": ts})
    return "activated"
